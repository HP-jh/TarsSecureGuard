package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"runtime"
	"time"

	"tsg/ohos-core/internal/discover"
	"tsg/ohos-core/internal/node"
	"tsg/ohos-core/internal/proto"
)

type errorOutput struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func fail(w io.Writer, msg string) int {
	writeJSON(w, errorOutput{OK: false, Error: msg})
	return 1
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		return fail(stdout, "用法：tsg-ohos-core <version|validate-url|tick|scan>")
	}
	switch args[0] {
	case "version":
		writeJSON(stdout, map[string]any{
			"ok":        true,
			"version":   proto.Version,
			"goos":      runtime.GOOS,
			"goarch":    runtime.GOARCH,
			"goVersion": runtime.Version(),
		})
		return 0
	case "validate-url":
		if len(args) != 2 {
			return fail(stdout, "用法：tsg-ohos-core validate-url <url>")
		}
		normalized, err := proto.NormalizeGatewayURL(args[1])
		if err != nil {
			return fail(stdout, err.Error())
		}
		writeJSON(stdout, map[string]any{"ok": true, "url": normalized})
		return 0
	case "tick":
		fs := flag.NewFlagSet("tick", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		outboxPath := fs.String("outbox", "", "离线回执队列文件路径（留空仅内存）")
		if err := fs.Parse(args[1:]); err != nil {
			return fail(stdout, "tick 参数不合法："+err.Error())
		}
		data, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
		if err != nil {
			return fail(stdout, "读取输入失败："+err.Error())
		}
		var in node.TickInput
		if err := json.Unmarshal(data, &in); err != nil {
			return fail(stdout, "输入不是有效 JSON："+err.Error())
		}
		if err := node.ValidateConfig(&in.Config); err != nil {
			return fail(stdout, err.Error())
		}
		var store node.PendingStore = &node.MemoryStore{}
		if *outboxPath != "" {
			store = &node.FileStore{Path: *outboxPath}
		}
		client := node.NewClient(in.Config.BaseURL, in.Config.Token)
		out := node.Tick(context.Background(), client, store, in)
		writeJSON(stdout, out)
		if !out.OK {
			return 1
		}
		return 0
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		ms := fs.Int("ms", 3000, "监听时长（毫秒）")
		host := fs.String("host", "0.0.0.0", "UDP 监听地址")
		port := fs.Int("port", proto.DiscoveryPort, "UDP 监听端口")
		if err := fs.Parse(args[1:]); err != nil {
			return fail(stdout, "scan 参数不合法："+err.Error())
		}
		if *ms < 200 || *ms > 30000 {
			return fail(stdout, "--ms 需在 200–30000 之间")
		}
		if *port < 1 || *port > 65535 {
			return fail(stdout, "--port 需在 1–65535 之间")
		}
		beacons, err := discover.ScanOn(*host, *port, time.Duration(*ms)*time.Millisecond)
		if err != nil {
			return fail(stdout, err.Error())
		}
		writeJSON(stdout, map[string]any{"ok": true, "beacons": beacons})
		return 0
	default:
		return fail(stdout, "未知子命令："+args[0])
	}
}
