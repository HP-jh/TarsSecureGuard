// tsg-hostguard：宿主防火墙姿态采集 + 离线验签 + 主动 canary。
//
// 用途：把"我配了防火墙"变成"我能证明它按预期工作"。
// 只约束 agent 进程树，不动整机策略；不安装驱动、不替换系统防火墙。
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/hostguard"
	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "posture":
		cmdPosture(os.Args[2:])
	case "verify":
		cmdVerify(os.Args[2:])
	case "canary":
		cmdCanary(os.Args[2:])
	case "plan":
		cmdPlan(os.Args[2:])
	case "envscan":
		cmdEnvscan(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n", os.Args[1])
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `tsg-hostguard —— 宿主防火墙姿态证据

  posture  [-out report.json] [-key id_ed25519] [-pq-key id_mldsa65] [-pq-alg mldsa65] [-agent-uid N] [-agent-path PATH] [-envscan] [-env-uid N] [-env-redact] [-env-salt S]
  verify   -file report.json [-sig report.json.sig] [-pq-sig report.json.sig.pq] [-require-pq] -pub id_ed25519.pub
  canary   [-target host:port] [-expect block|allow] [-timeout 3s]
  plan     [-uid N] [-allow-port 3128,8080] [-allow-dns]
  envscan  [-uid N] [-path PATH] [-out envscan.json] [-redact] [-salt S]

posture 采集默认策略/规则量/监听面/发现项，可选 Ed25519 分离签名；
verify 离线验签；canary 用真实连接结果当证据；plan 只打印方案，不执行；
envscan 只列出 agent 进程里有密钥形状的环境变量名，不读取也不输出变量值。
`)
	os.Exit(2)
}

func cmdPosture(args []string) {
	fs := flag.NewFlagSet("posture", flag.ExitOnError)
	out := fs.String("out", "", "报告输出路径（留空打印到 stdout，不签名）")
	key := fs.String("key", "", "Ed25519 私钥路径（给出则生成 .sig）")
	pqKey := fs.String("pq-key", "", "ML-DSA 私钥路径（给出则同时生成 .sig.pq）")
	pqAlg := fs.String("pq-alg", pqsign.AlgMLDSA65, "ML-DSA 参数集：mldsa44 / mldsa65 / mldsa87")
	uid := fs.Int("agent-uid", -1, "agent 专用 UID（Linux），用于判断是否 root 运行")
	path := fs.String("agent-path", "", "agent 二进制路径（记录到报告）")
	envScan := fs.Bool("envscan", false, "同时扫 agent 进程的环境变量密钥形状，并入已签名报告（仅 Linux）")
	envUID := fs.Int("env-uid", -1, "环境变量扫描的目标 UID（默认跟随 agent-uid / 当前 uid；-1 表示全部可见进程）")
	envRedact := fs.Bool("env-redact", false, "环境变量名脱敏为 类别#哈希（报告会被贴进交付文档时建议开）")
	envSalt := fs.String("env-salt", "", "脱敏盐（同一盐跨轮可对账；换盐即换哈希）")
	fs.Parse(args)

	user := ""
	if u := os.Getenv("USER"); u != "" {
		user = u
	} else if u := os.Getenv("USERNAME"); u != "" {
		user = u
	}
	scope := hostguard.AgentScope{Binary: *path, UID: *uid, User: user}
	if *uid < 0 && runtime.GOOS == "linux" {
		scope.UID = os.Getuid()
	}
	r, err := hostguard.Collect(scope)
	if err != nil {
		fatal(err)
	}
	if *envScan {
		scanUID := *envUID
		if scanUID < 0 && *uid < 0 && runtime.GOOS == "linux" {
			scanUID = os.Getuid()
		}
		if scanUID < 0 && *uid >= 0 {
			scanUID = *uid
		}
		es, err := hostguard.ScanAgentEnv(scanUID, *path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "警告: envscan 跳过（%v）\n", err)
		} else {
			if *envRedact {
				es = hostguard.RedactEnvScan(es, *envSalt)
			}
			hostguard.AttachEnvScan(&r, es)
		}
	}

	if *out == "" {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Fprintf(os.Stdout, "%s\n", string(b))
		return
	}
	var sigPath, pqPath string
	if *key != "" {
		k, err := hostguard.LoadPrivateKey(*key)
		if err != nil {
			fatal(fmt.Errorf("加载私钥: %w", err))
		}
		if *pqKey != "" {
			seed, serr := hostguard.LoadPQSeed(*pqKey, *pqAlg)
			if serr != nil {
				fatal(fmt.Errorf("加载后量子私钥: %w", serr))
			}
			sigPath, pqPath, err = hostguard.WriteSignedDual(*out, r, k, *pqAlg, seed)
			if err != nil {
				fatal(fmt.Errorf("写报告: %w", err))
			}
		} else {
			sigPath, err = hostguard.WriteSigned(*out, r, k)
			if err != nil {
				fatal(fmt.Errorf("写报告: %w", err))
			}
		}
	} else {
		if _, err := hostguard.WriteSigned(*out, r, nil); err != nil {
			fatal(fmt.Errorf("写报告: %w", err))
		}
	}

	fmt.Fprintf(os.Stdout, "报告: %s\n", *out)
	if sigPath != "" {
		fmt.Fprintf(os.Stdout, "签名: %s\n", sigPath)
	}
	if pqPath != "" {
		fmt.Fprintf(os.Stdout, "后量子签名: %s\n", pqPath)
	}
	fmt.Fprintf(os.Stdout, "平台: %s  防火墙: %s enabled=%v inbound=%s outbound=%s rules=%d\n",
		r.Platform, r.Firewall.Framework, r.Firewall.Enabled,
		r.Firewall.DefaultInbound, r.Firewall.DefaultOutbound, r.Firewall.RuleCount)
	for _, f := range r.Findings {
		fmt.Fprintf(os.Stdout, "  [%s] %s — %s\n", strings.ToUpper(f.Level), f.Title, f.Detail)
	}
}

func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	file := fs.String("file", "", "报告 JSON")
	sig := fs.String("sig", "", "签名文件（默认 <file>.sig）")
	pqSig := fs.String("pq-sig", "", "后量子签名文件（默认 <sig>.pq，存在则自动验）")
	requirePQ := fs.Bool("require-pq", false, "没有 .sig.pq 时判失败")
	pubPath := fs.String("pub", "", "Ed25519 公钥（base64 或 raw 32 字节）")
	fs.Parse(args)
	if *file == "" || *pubPath == "" {
		fatal(errors.New("需要 -file 与 -pub"))
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		fatal(err)
	}
	if *sig == "" {
		*sig = *file + ".sig"
	}
	sigB, err := os.ReadFile(*sig)
	if err != nil {
		fatal(err)
	}
	pqPath := *pqSig
	if pqPath == "" {
		cand := *sig + ".pq"
		if _, serr := os.Stat(cand); serr == nil {
			pqPath = cand
		}
	}
	pqB64 := ""
	if pqPath != "" {
		pb, perr := os.ReadFile(pqPath)
		if perr != nil {
			fatal(perr)
		}
		pqB64 = strings.TrimSpace(string(pb))
	}
	pub, err := hostguard.LoadPublicKey(*pubPath)
	if err != nil {
		fatal(err)
	}
	if err := hostguard.VerifyReportPQ(b, string(sigB), pqB64, pub, *requirePQ); err != nil {
		fmt.Fprintf(os.Stdout, "TAMPERED / INVALID: %v\n", err)
		os.Exit(1)
	}
	var r hostguard.Report
	_ = json.Unmarshal(b, &r)
	if pqB64 != "" {
		fmt.Fprintf(os.Stdout, "INTACT: %s %s %s（Ed25519 + ML-DSA 双签一致）\n", r.Schema, r.Platform, r.GeneratedAt)
	} else {
		fmt.Fprintf(os.Stdout, "INTACT: %s %s %s（签名与内容一致，未带后量子签名）\n", r.Schema, r.Platform, r.GeneratedAt)
	}
}

func cmdCanary(args []string) {
	fs := flag.NewFlagSet("canary", flag.ExitOnError)
	target := fs.String("target", "169.254.169.254:80", "探测目标 host:port")
	expect := fs.String("expect", "block", "block 或 allow")
	timeout := fs.Duration("timeout", 3*time.Second, "连接超时")
	fs.Parse(args)

	block := *expect == "block"
	res := hostguard.Canary(*target, block, *timeout)
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintf(os.Stdout, "%s\n", string(b))
	if !res.Pass {
		os.Exit(1)
	}
}

func cmdPlan(args []string) {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	uid := fs.Int("uid", 0, "Linux agent 专用 UID")
	ports := fs.String("allow-port", "", "额外放行端口，逗号分隔")
	dns := fs.Bool("allow-dns", true, "放行 DNS 53")
	fs.Parse(args)
	var ps []int
	for _, s := range strings.Split(*ports, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			fatal(errors.New(fmt.Sprintf("端口 %q 不是数字", s)))
		}
		ps = append(ps, n)
	}
	plan := hostguard.BuildPlan(runtime.GOOS, *uid, ps, *dns)
	b, _ := json.MarshalIndent(plan, "", "  ")
	fmt.Fprintf(os.Stdout, "%s\n", string(b))
}

func cmdEnvscan(args []string) {
	fs := flag.NewFlagSet("envscan", flag.ExitOnError)
	uid := fs.Int("uid", -1, "要扫描的 UID（默认当前用户）")
	binary := fs.String("path", "", "只扫这个可执行文件的进程（可选）")
	out := fs.String("out", "", "结果输出路径（留空打印到 stdout）")
	redact := fs.Bool("redact", false, "变量名脱敏为 类别#哈希")
	salt := fs.String("salt", "", "脱敏盐（同一盐跨轮可对账）")
	fs.Parse(args)
	if *uid < 0 {
		*uid = os.Getuid()
	}
	res, err := hostguard.ScanAgentEnv(*uid, *binary)
	if err != nil {
		fatal(err)
	}
	if *redact {
		res = hostguard.RedactEnvScan(res, *salt)
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	if *out != "" {
		if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
			fatal(fmt.Errorf("写结果: %w", err))
		}
		fmt.Fprintf(os.Stdout, "结果: %s  命中 %d 个进程\n", *out, len(res.Matches))
	} else {
		fmt.Fprintf(os.Stdout, "%s\n", string(b))
	}
	if len(res.Matches) > 0 {
		os.Exit(1) // 当门禁用：有命中即非零退出
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(2)
}
