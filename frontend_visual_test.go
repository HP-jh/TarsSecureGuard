package main

// v5.5.46：视觉层回归。这一轮把 UI 从"克制的平铺"改成"体检台式"：
// 首屏一块大仪表、卡片有层次、动效只在数据变化时发生。
// 这些属于纯前端资产，check.sh 的门禁看不见，所以用文本断言兜住结构：
// 一旦有人把 hero 删掉、把动效做成无法关闭、或把评分口径改成随机数，测试就红。

import (
	"strings"
	"testing"
)

func TestFrontendHeroPanelExists(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`class="hero-panel" id="hero-panel"`,
		`id="gauge-fill"`,
		`id="gauge-score-num"`,
		`onclick="runQuickScan()"`,
		`id="hero-chips"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("体检台缺少 %q", want)
		}
	}
}

func TestFrontendHeroScoreIsDerivedNotRandom(t *testing.T) {
	html := frontendIndex(t)
	if strings.Contains(html, "Math.random") {
		t.Error("评分不允许用随机数：体检结论必须能对得上真实计数")
	}
	for _, want := range []string{
		`function healthScore(d)`,
		`rate * 60`,
		`function setGauge(score)`,
		`api/status`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("评分链路缺少 %q", want)
		}
	}
}

func TestFrontendMotionRespectsReducedPreference(t *testing.T) {
	html := frontendIndex(t)
	if !strings.Contains(html, `matchMedia('(prefers-reduced-motion: reduce)')`) {
		t.Error("脚本侧没有读取 prefers-reduced-motion")
	}
	if strings.Count(html, "@media (prefers-reduced-motion: reduce)") < 3 {
		t.Error("样式侧减少动效的分支不足：新加动画没被总闸覆盖")
	}
	if !strings.Contains(html, "if (prefersReducedMotion) return;") {
		t.Error("涟漪没做减动效短路")
	}
}

func TestFrontendNumbersDoNotReplayOnPoll(t *testing.T) {
	html := frontendIndex(t)
	if !strings.Contains(html, "el.dataset.val === String(target)") {
		t.Error("数字动画没做同值跳过：5 秒轮询会让 KPI 反复从 0 滚起")
	}
}

func TestFrontendNoExternalAssets(t *testing.T) {
	html := frontendIndex(t)
	for _, bad := range []string{"fonts.googleapis.com", "cdn.jsdelivr.net", "unpkg.com"} {
		if strings.Contains(html, bad) {
			t.Errorf("引入了外链资源 %q：网关要能离线开页面", bad)
		}
	}
}

func TestFrontendTrendChartHasRenderer(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`function drawTrend()`,
		`function pushTrend(total)`,
		`采样中`,
		`prefersReducedMotion) { paint(1); return; }`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("趋势图缺少 %q：这张卡片可能又退回空白", want)
		}
	}
}
