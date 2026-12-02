package main

// agentplan_http.go —— E4 的 HTTP 接线：
//   GET  /api/agent/plan        列出模板 + 当前可用计划来源
//   POST /api/agent/plan        生成计划（manual / template / llm 三选一）
//   POST /api/agent/plan/run    执行计划（逐步过闸门，报告由内置 Verifier 出）
//
// 与 R5 的分工：计划接口只出"纸面"，任何 shell 步骤真正执行时仍然要
// cap_token + 六层闸门；计划不能给自己授权。run 接口的 cap_token 透传给
// 执行适配器，由 capVerify 校验用户+角色+命令+意图四要素。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

const agentPlanMaxBody = 64 << 10

type agentExecAdapter struct{}

func (agentExecAdapter) Preflight(s agent.Step, user, role string) (bool, string, string) {
	af_placeholder()
}
