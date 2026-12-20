package main

// semanticguard_chain.go —— 把语义守卫的判定过程搬进 internal/guard 编排层。
//
// 以前 sgClassify 是一段 120 行的顺序代码：静态分级 → 缓存 → 配额 → 引擎/降级，
// 每一步都要手写 return，加一环就要重新审一遍短路顺序。现在环是环、链是链：
// 每个环节只回答"我这环判什么"，短路靠 guard.Stage.terminal，顺序靠注册顺序。
// 顺序即安全边界：static 必须在 engine 之前（引擎不可用时硬违规仍被拦）。
//
// 状态端点通过 sgPipeline() 直接读链上环节名，不再维护第二份手抄清单。

import (
	"context"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/semanticguard"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/guard"
)

var sgChainInst = buildSemanticGuardChain()

// sgPipeline 返回语义守卫流水线的环节名（状态端点/审计用）。
func sgPipeline() []string { return sgChainInst.StageNames() }

func buildSemanticGuardChain() *guard.Chain {
	ch := guard.NewChain("semantic-guard")

	// 1) 静态分级：硬违规直接 block，明显无害直接 allow，其余进灰区。
	ch.AddStage(guard.Stage{Name: "static", Eval: func(_ context.Context, in guard.Input) (guard.Decision, bool) {
		cfg := sgGetConfig()
		fp := sgFingerprint(in.Text)
		markTotal()
		if !cfg.Enabled {
			if v, why := sgStaticCheck(in.Text); v == sgBlock {
				markBlocked()
				return guard.Decision{Level: guard.Block, Reason: why, Source: "static-deny", Fingerprint: fp}, true
			}
			return guard.Decision{Level: guard.Allow, Reason: "semanticGuard off", Source: "static", Fingerprint: fp}, true
		}
		static, why := sgStaticCheck(in.Text)
		switch static {
		case sgBlock:
			markBlocked()
			return guard.Decision{Level: guard.Block, Reason: why, Source: "static-deny", Fingerprint: fp}, true
		case sgAllow:
			return guard.Decision{Level: guard.Allow, Reason: why, Source: "static-allow", Fingerprint: fp}, true
		}
		return guard.Decision{Level: guard.Gray, Reason: why, Source: "static", Fingerprint: fp}, false
	}})

	// 2) 指纹缓存：只缓存确定结论，命中即复用（缓存值只能由单向合并产生）。
	ch.AddStage(guard.Stage{Name: "cache", Eval: func(_ context.Context, in guard.Input) (guard.Decision, bool) {
		cfg := sgGetConfig()
		fp := sgFingerprint(in.Text)
		sgMu.Lock()
		sgStats.Gray++
		if e, ok := sgCache[fp]; ok && timeNowBefore(e.expireAt) {
			sgStats.CacheHit++
			if e.verdict == sgBlock {
				sgStats.Blocked++
			}
			sgMu.Unlock()
			return guard.Decision{Level: sgLevelOf(e.verdict), Reason: e.reason, Source: "cache", Fingerprint: fp}, true
		}
		sgMu.Unlock()
		_ = cfg
		return guard.Decision{Level: guard.Allow, Source: "cache"}, false
	}})

	// 3) 灰区单 IP 配额：超限按 fail-close（宁拒绝不放行）。
	ch.AddStage(guard.Stage{Name: "quota", Eval: func(_ context.Context, in guard.Input) (guard.Decision, bool) {
		cfg := sgGetConfig()
		fp := sgFingerprint(in.Text)
		ip := in.Field("ip")
		if !sgTakeGrayQuota(ip, cfg.GrayIPPerMin) {
			markEngineFail()
			return guard.Decision{
				Level:       guard.Block,
				Reason:      "灰区检测配额超限（单 IP " + fmt.Sprint(cfg.GrayIPPerMin) + "/分钟）",
				Source:      "fail-close",
				Fingerprint: fp,
			}, true
		}
		return guard.Decision{Level: guard.Allow, Source: "quota"}, false
	}})

	// 4) 引擎裁决；不可用时按 E3 降级链先问规则灰区，规则也拿不准才 fail-close。
	ch.AddStage(guard.Stage{Name: "engine", Eval: func(ctx context.Context, in guard.Input) (guard.Decision, bool) {
		cfg := sgGetConfig()
		fp := sgFingerprint(in.Text)
		degrade := func(why string) (guard.Decision, bool) {
			markEngineFail()
			if !cfg.Degrade {
				return guard.Decision{
					Level:       guard.Block,
					Reason:      why + "，fail-close 拒绝（降级已关闭）",
					Source:      "fail-close",
					Fingerprint: fp,
				}, true
			}
			dec := sgDegradeDecide(in.Text, fp)
			sgMu.Lock()
			sgStats.Degraded++
			if dec.Verdict == sgBlock {
				sgStats.Blocked++
			}
			sgMu.Unlock()
			dec.Reason = why + "；" + dec.Reason
			auditLog("SEMANTIC_DEGRADED", "system",
				fmt.Sprintf("fp=%s 引擎不可用，降级规则判定=%s %s", fp, dec.Verdict, dec.Reason))
			return guard.Decision{Level: sgLevelOf(dec.Verdict), Reason: dec.Reason, Source: "degrade:rules", Fingerprint: fp}, true
		}
		if cfg.EngineURL == "" {
			return degrade("语义引擎未配置（semantic_guard.engine_url）")
		}
		ai, aiWhy, lat, err := sgEngineAskCtx(ctx, cfg.EngineURL, in.Text)
		if err != nil {
			return degrade("语义引擎不可用: " + err.Error())
		}
		final := sgMerge(sgGray, ai, fp)
		sgCachePut(fp, final, "engine: "+aiWhy, cfg)
		sgMu.Lock()
		if final == sgBlock {
			sgStats.Blocked++
		}
		sgMu.Unlock()
		return guard.Decision{Level: sgLevelOf(final), Reason: "engine: " + aiWhy, Source: "engine", Fingerprint: fp, LatencyMS: lat}, true
	}})

	return ch
}

func timeNowBefore(t time.Time) bool { return time.Now().Before(t) }

func markTotal()      { sgMu.Lock(); sgStats.Total++; sgMu.Unlock() }
func markBlocked()    { sgMu.Lock(); sgStats.Blocked++; sgMu.Unlock() }
func markEngineFail() { sgMu.Lock(); sgStats.EngineFail++; sgMu.Unlock() }

func sgLevelOf(v sgVerdict) guard.Level {
	switch v {
	case sgAllow:
		return guard.Allow
	case sgGray:
		return guard.Gray
	default:
		return guard.Block
	}
}

// sgDegradeDecide 在引擎不可用时给出规则判定（阈值与规则在 internal/semanticguard）。
// 来源统一标记 degrade:rules，可统计、可回溯；低于阈值按正常对话放行。
func sgDegradeDecide(text, fp string) sgDecision {
	score, hits := semanticguard.Score(text)
	reason := fmt.Sprintf("规则降级判定 score=%d hits=%v", score, hits)
	if score >= semanticguard.DecisionThreshold {
		return sgDecision{Verdict: sgBlock, Reason: reason, Source: "degrade:rules", Fp: fp}
	}
	return sgDecision{Verdict: sgAllow, Reason: reason, Source: "degrade:rules", Fp: fp}
}
