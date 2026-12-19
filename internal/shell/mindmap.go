package shell

// mindmap.go —— v5.7.0 预留的思维导图只读 shell 接口。
// 只允许列目录、读文档、导出上下文；运行、写节点、A/B 选择与模块沉淀必须走带角色门禁的 HTTP API。

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type mindCap interface {
	List() ([]map[string]interface{}, error)
	Get(id string) (map[string]interface{}, error)
	Context(id, format string, maxRunes int) (string, error)
}

// SetMindmap 注入思维导图只读能力（nil 时对应命令显式报错）。
func (sh *Shell) SetMindmap(c mindCap) {
	sh.mind = c
}

func (sh *Shell) registerMindmapCommands() {
	sh.commands["mind.list"] = command{
		Desc: "列出思维导图及其运行状态（只读）", Trust: TrustObserve, MinArgs: 0,
		Run: func(sh *Shell, c Caller, args []string) (interface{}, error) {
			if sh.mind == nil {
				return nil, fmt.Errorf("%w: 思维导图能力未注入", ErrBadArgs)
			}
			list, err := sh.mind.List()
			if err != nil {
				return nil, err
			}
			return map[string]interface{}{"maps": list, "total": len(list)}, nil
		},
	}
	sh.commands["mind.get"] = command{
		Desc: "读取思维导图文档与运行态：mind.get <id>", Trust: TrustObserve, MinArgs: 1,
		Semantic: func(args []string) error {
			return checkID(args[0])
		},
		Run: func(sh *Shell, c Caller, args []string) (interface{}, error) {
			if sh.mind == nil {
				return nil, fmt.Errorf("%w: 思维导图能力未注入", ErrBadArgs)
			}
			return sh.mind.Get(strings.TrimSpace(args[0]))
		},
	}
	sh.commands["mind.context"] = command{
		Desc: "读取思维导图智能体上下文：mind.context <id> [markdown|json] [最大字符数]", Trust: TrustObserve, MinArgs: 1,
		Semantic: func(args []string) error {
			if err := checkID(args[0]); err != nil {
				return err
			}
			if len(args) > 1 {
				f := strings.ToLower(strings.TrimSpace(args[1]))
				if f != "markdown" && f != "json" {
					return errors.New("format 只能是 markdown 或 json")
				}
			}
			if len(args) > 2 {
				n, err := strconv.Atoi(strings.TrimSpace(args[2]))
				if err != nil || n < 500 || n > 40000 {
					return errors.New("最大字符数需在 500-40000 之间")
				}
			}
			return nil
		},
		Run: func(sh *Shell, c Caller, args []string) (interface{}, error) {
			if sh.mind == nil {
				return nil, fmt.Errorf("%w: 思维导图能力未注入", ErrBadArgs)
			}
			format := "markdown"
			if len(args) > 1 {
				format = strings.ToLower(strings.TrimSpace(args[1]))
			}
			maxRunes := 12000
			if len(args) > 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(args[2])); err == nil {
					maxRunes = n
				}
			}
			text, err := sh.mind.Context(strings.TrimSpace(args[0]), format, maxRunes)
			if err != nil {
				return nil, err
			}
			return map[string]interface{}{"id": args[0], "format": format, "context": text}, nil
		},
	}
}
