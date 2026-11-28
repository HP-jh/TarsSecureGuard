package shell

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// hostCap 描述主机命令依赖的能力占位——网关注入 platform.Provider 的适配器，
// shell 包不 import platform，保持自己的零内部依赖边界。
// 返回统一用 map/切片，避免业务类型泄漏进本包。
type hostCap interface {
	SysInfo(ctx context.Context) (map[string]interface{}, error)
	Ports(ctx context.Context) ([]map[string]interface{}, error)
	Processes(ctx context.Context, limit int) ([]map[string]interface{}, error)
	Services(ctx context.Context) ([]map[string]interface{}, error)
	Firewall(ctx context.Context) (map[string]interface{}, error)
}

// kbCap 是知识库能力的最小接口。网关侧用 *KnowledgeBase 适配；
// 每个方法都带 Caller，让适配器在能力边界处按角色做分级过滤——
// 智能体只允许读/写 L1 及以下，管理员不受限。
type kbCap interface {
	Search(c Caller, query string, max int) ([]map[string]interface{}, error)
	GetByID(c Caller, id string) (map[string]interface{}, error)
	ListByCategory(c Caller, category string, max int) ([]map[string]interface{}, error)
	Stats(c Caller) map[string]interface{}
	Add(c Caller, title, category, content string, tags []string) (map[string]interface{}, error)
	DeleteByID(c Caller, id string) error
}

var startAt = time.Now()

func (sh *Shell) register() {
	// R1：每条命令必须显式声明信任级与最少参数个数；语义门控可留 nil，
	// 但信任级不允许省略——省略即 TrustNone，等于默认禁用。
	reg := func(name, desc string, trust Trust, minArgs int, sem func([]string) error, adminOnly bool,
		fn func(sh *Shell, c Caller, args []string) (interface{}, error)) {
		sh.commands[name] = command{Desc: desc, AdminOnly: adminOnly, Trust: trust,
			MinArgs: minArgs, Semantic: sem, Run: fn}
	}

	reg("help", "列出全部可用命令", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		return sh.Commands(), nil
	})

	reg("version", "网关版本与运行时长", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		return map[string]interface{}{
			"version":  sh.version,
			"uptime_s": int(time.Since(startAt).Seconds()),
		}, nil
	})

	// ---- 知识库：智能体唯一可写的面 ----
	reg("kb.search", "搜索长期知识库：kb.search <关键词>", TrustObserve, 1, func(a []string) error {
		if strings.TrimSpace(a[0]) == "" {
			return fmt.Errorf("关键词不能为空")
		}
		if len(a[0]) > maxQueryLen {
			return fmt.Errorf("关键词最长 %d 字节", maxQueryLen)
		}
		return nil
	}, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
			return nil, fmt.Errorf("%w: 需要 1 个关键词", ErrBadArgs)
		}
		if sh.kb == nil {
			return nil, errKBMissing()
		}
		return sh.kb.Search(c, sanitizeText(args[0], maxQueryLen), 20)
	})

	reg("kb.get", "读取一条知识：kb.get <id>", TrustObserve, 1, func(a []string) error {
		return checkID(a[0])
	}, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("%w: 需要 1 个条目 id", ErrBadArgs)
		}
		if sh.kb == nil {
			return nil, errKBMissing()
		}
		return sh.kb.GetByID(c, sanitizeText(args[0], 64))
	})

	reg("kb.list", "按分类列出知识：kb.list [分类]", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		cat := ""
		if len(args) > 0 {
			cat = sanitizeText(args[0], 32)
		}
		if sh.kb == nil {
			return nil, errKBMissing()
		}
		return sh.kb.ListByCategory(c, cat, 50)
	})

	reg("kb.stats", "知识库统计", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.kb == nil {
			return nil, errKBMissing()
		}
		return sh.kb.Stats(c), nil
	})

	reg("kb.add", "写入长期知识（固定 L1 内部级）：kb.add <标题> <分类> <内容> [标签,逗号分隔]",
		TrustWrite, 3, func(a []string) error {
			if len(a[0]) > maxTitleLen {
				return fmt.Errorf("标题最长 %d 字节", maxTitleLen)
			}
			if len(a[2]) > maxContentLen {
				return fmt.Errorf("内容最长 %d 字节", maxContentLen)
			}
			if len(a[1]) > 32 {
				return fmt.Errorf("分类最长 32 字节")
			}
			return nil
		}, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
			if len(args) < 3 {
				return nil, fmt.Errorf("%w: 需要 标题 分类 内容 三个参数", ErrBadArgs)
			}
			title := sanitizeText(args[0], maxTitleLen)
			category := sanitizeText(args[1], 32)
			content := sanitizeText(args[2], maxContentLen)
			if title == "" || category == "" || content == "" {
				return nil, fmt.Errorf("%w: 标题/分类/内容不能为空", ErrBadArgs)
			}
			var tags []string
			if len(args) > 3 {
				for _, t := range strings.Split(args[3], ",") {
					if t = sanitizeText(t, 24); t != "" {
						tags = append(tags, t)
					}
					if len(tags) >= maxTagCount {
						break
					}
				}
			}
			if sh.kb == nil {
				return nil, errKBMissing()
			}
			out, err := sh.kb.Add(c, title, category, content, tags)
			if err != nil {
				return nil, err
			}
			out["written_by"] = c.Name
			out["level"] = "internal" // 智能体写入固定 L1，见包注释
			return out, nil
		})

	reg("kb.delete", "删除知识条目（仅管理员）：kb.delete <id>", TrustPrivileged, 1, func(a []string) error {
		return checkID(a[0])
	}, true, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("%w: 需要 1 个条目 id", ErrBadArgs)
		}
		if sh.kb == nil {
			return nil, errKBMissing()
		}
		return map[string]interface{}{"deleted": args[0]}, sh.kb.DeleteByID(c, sanitizeText(args[0], 64))
	})

	// ---- 主机只读命令：无权限时显式报错，不返回空 ----
	reg("sys.info", "主机系统信息（只读）", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.host == nil {
			return nil, errHostMissing()
		}
		return sh.cachedSys()
	})

	reg("net.ports", "本机监听端口（只读）", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.host == nil {
			return nil, errHostMissing()
		}
		return sh.cachedPorts()
	})

	reg("proc.list", "进程列表（只读）：proc.list [数量上限]", TrustObserve, 0, func(a []string) error {
		if len(a) == 0 {
			return nil
		}
		n, err := strconv.Atoi(a[0])
		if err != nil || n <= 0 || n > maxProcLimit {
			return fmt.Errorf("上限必须是 1..%d 的整数", maxProcLimit)
		}
		return nil
	}, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.host == nil {
			return nil, errHostMissing()
		}
		limit := 50
		if len(args) > 0 {
			n, err := strconv.Atoi(args[0])
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("%w: 上限必须是正整数", ErrBadArgs)
			}
			limit = n
		}
		if limit > maxProcLimit {
			limit = maxProcLimit
		}
		return sh.cachedProcs(limit)
	})

	reg("svc.list", "系统服务状态（只读）", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.host == nil {
			return nil, errHostMissing()
		}
		return sh.cachedServices()
	})

	reg("fw.status", "防火墙状态（只读）", TrustObserve, 0, nil, false, func(sh *Shell, c Caller, args []string) (interface{}, error) {
		if sh.host == nil {
			return nil, errHostMissing()
		}
		return sh.cachedFirewall()
	})
}

func errKBMissing() error   { return fmt.Errorf("shell: 知识库未就绪") }
func errHostMissing() error { return fmt.Errorf("shell: 主机采集能力未注入") }
