package main

// canvas_schedule.go —— v5.5.98 画布定时执行器。
//
// 配置随 CanvasFlow.Schedule 持久化，调度状态写入 state/canvas-schedule.json。
// 只支持两种模式：interval（每 N 分钟）与标准 5 字段 cron（分 时 日 月 周）。
// 同一画布不重入：上一轮未结束时本次跳过并记录 skipped，避免堆积。

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
	"unicode/utf8"
)

type canvasScheduleEntry struct {
	LastRunAt      time.Time `json:"lastRunAt,omitempty"`
	NextRunAt      time.Time `json:"nextRunAt,omitempty"`
	LastStatus     string    `json:"lastStatus,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
	LastDurationMs int64     `json:"lastDurationMs,omitempty"`
}

type canvasCronSpec struct {
	minute map[int]bool
	hour   map[int]bool
	dom    map[int]bool
	month  map[int]bool
	dow    map[int]bool
	domAny bool
	dowAny bool
}

var (
	canvasSchedMu      sync.Mutex
	canvasSchedState   = map[string]canvasScheduleEntry{}
	canvasSchedRunning = map[string]bool{}
	canvasSchedLoaded  bool
)

func canvasScheduleMode(s *CanvasSchedule) string {
	if s == nil {
		return ""
	}
	m := strings.ToLower(strings.TrimSpace(s.Mode))
	if m != "" {
		return m
	}
	if s.IntervalMinutes > 0 {
		return "interval"
	}
	if strings.TrimSpace(s.Cron) != "" {
		return "cron"
	}
	return ""
}

func canvasScheduleLocation(tz string) (*time.Location, error) {
	tz = strings.TrimSpace(tz)
	if tz == "" || strings.EqualFold(tz, "local") {
		return time.Local, nil
	}
	if strings.EqualFold(tz, "utc") {
		return time.UTC, nil
	}
	if len(tz) > 64 {
		return nil, errors.New("timezone 过长")
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, errors.New("未知时区: " + tz)
	}
	return loc, nil
}

// validateCanvasSchedule 校验定时配置；flowPersona 用于确认 Persona 覆盖值合法。
func validateCanvasSchedule(s *CanvasSchedule, flowPersona string, addErr func(string)) {
	if s == nil {
		return
	}
	mode := canvasScheduleMode(s)
	if s.Enabled {
		if mode != "interval" && mode != "cron" {
			addErr("定时任务：启用时 mode 必须是 interval 或 cron（并填写对应参数）")
		}
		if strings.TrimSpace(s.Goal) == "" {
			addErr("定时任务：启用时必须填写 goal")
		}
	} else if mode != "" && mode != "interval" && mode != "cron" {
		addErr("定时任务：mode 只能是 interval 或 cron")
	}
	if utf8.RuneCountInString(s.Goal) > 4000 || strings.ContainsRune(s.Goal, 0) {
		addErr("定时任务：goal 不超过 4000 字且不含控制字符")
	}
	if len(s.Model) > 128 || strings.ContainsAny(s.Model, "\r\n\t\x00") {
		addErr("定时任务：模型名过长或含控制字符")
	}
	if strings.TrimSpace(s.Persona) != "" && !canvasPersonaKnown(strings.TrimSpace(s.Persona)) {
		addErr("定时任务：引用了未知职业: " + s.Persona)
	}
	if _, err := canvasScheduleLocation(s.Timezone); err != nil {
		addErr("定时任务：" + err.Error())
	}
	if mode == "interval" {
		if s.IntervalMinutes < 1 || s.IntervalMinutes > 7*24*60 {
			addErr("定时任务：intervalMinutes 需在 1-10080 之间（最长 7 天）")
		}
	} else if mode == "cron" {
		expr := strings.TrimSpace(s.Cron)
		if expr == "" {
			addErr("定时任务：cron 模式需要 5 字段表达式（分 时 日 月 周）")
		} else if len(expr) > 128 {
			addErr("定时任务：cron 表达式过长")
		} else if _, err := parseCanvasCron5(expr); err != nil {
			addErr("定时任务：" + err.Error())
		}
	}
	_ = flowPersona
}

func parseCanvasCronField(field string, lo, hi int, dow bool) (map[int]bool, bool, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil, false, errors.New("cron 字段不能为空")
	}
	any := field == "*"
	out := map[int]bool{}
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false, errors.New("cron 列表含空项")
		}
		step := 1
		base := part
		if i := strings.Index(part, "/"); i >= 0 {
			base = strings.TrimSpace(part[:i])
			sv := strings.TrimSpace(part[i+1:])
			n, err := strconv.Atoi(sv)
			if err != nil || n < 1 || n > 1440 {
				return nil, false, errors.New("cron 步长非法: " + part)
			}
			step = n
		}
		start, end := 0, 0
		switch {
		case base == "*":
			start, end = lo, hi
		case strings.Contains(base, "-"):
			sp := strings.SplitN(base, "-", 2)
			a, e1 := strconv.Atoi(strings.TrimSpace(sp[0]))
			b, e2 := strconv.Atoi(strings.TrimSpace(sp[1]))
			if e1 != nil || e2 != nil {
				return nil, false, errors.New("cron 范围非法: " + part)
			}
			start, end = a, b
		default:
			n, err := strconv.Atoi(base)
			if err != nil {
				return nil, false, errors.New("cron 数值非法: " + part)
			}
			start = n
			end = n
			if strings.Contains(part, "/") {
				end = hi
			}
		}
		maxAllowed := hi
		if dow {
			maxAllowed = 7
		}
		if start < lo || end > maxAllowed || start > end {
			return nil, false, errors.New("cron 字段超出范围: " + part)
		}
		for v := start; v <= end; v += step {
			vv := v
			if dow && vv == 7 {
				vv = 0
			}
			out[vv] = true
		}
	}
	if len(out) == 0 {
		return nil, false, errors.New("cron 字段没有匹配值")
	}
	return out, any, nil
}

func parseCanvasCron5(expr string) (*canvasCronSpec, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, errors.New("cron 需要 5 个字段：分 时 日 月 周")
	}
	spec := &canvasCronSpec{}
	var err error
	var any bool
	if spec.minute, _, err = parseCanvasCronField(fields[0], 0, 59, false); err != nil {
		return nil, err
	}
	if spec.hour, _, err = parseCanvasCronField(fields[1], 0, 23, false); err != nil {
		return nil, err
	}
	if spec.dom, spec.domAny, err = parseCanvasCronField(fields[2], 1, 31, false); err != nil {
		return nil, err
	}
	if spec.month, _, err = parseCanvasCronField(fields[3], 1, 12, false); err != nil {
		return nil, err
	}
	if spec.dow, spec.dowAny, err = parseCanvasCronField(fields[4], 0, 6, true); err != nil {
		return nil, err
	}
	// 周日写 7 时 dowAny 为 false；标准 cron 里 0 与 7 都代表周日。
	_ = any
	return spec, nil
}

func (s *canvasCronSpec) matches(t time.Time) bool {
	if !s.month[int(t.Month())] || !s.hour[t.Hour()] || !s.minute[t.Minute()] {
		return false
	}
	domOK := s.dom[t.Day()]
	dowOK := s.dow[int(t.Weekday())]
	if s.domAny && s.dowAny {
		return true
	}
	if s.domAny {
		return dowOK
	}
	if s.dowAny {
		return domOK
	}
	return domOK || dowOK
}

func (s *canvasCronSpec) next(after time.Time, loc *time.Location) (time.Time, error) {
	cur := after.In(loc)
	cur = time.Date(cur.Year(), cur.Month(), cur.Day(), cur.Hour(), cur.Minute(), 0, 0, loc).Add(time.Minute)
	limit := cur.AddDate(2, 0, 0)
	for cur.Before(limit) {
		if s.matches(cur) {
			return cur, nil
		}
		cur = cur.Add(time.Minute)
	}
	return time.Time{}, errors.New("cron 表达式在两年内没有匹配时间")
}

// canvasScheduleNext 返回 after 之后的下一次触发时间。
func canvasScheduleNext(s *CanvasSchedule, after time.Time) (time.Time, error) {
	if s == nil {
		return time.Time{}, errors.New("定时配置为空")
	}
	loc, err := canvasScheduleLocation(s.Timezone)
	if err != nil {
		return time.Time{}, err
	}
	mode := canvasScheduleMode(s)
	if mode == "interval" {
		if s.IntervalMinutes < 1 || s.IntervalMinutes > 7*24*60 {
			return time.Time{}, errors.New("intervalMinutes 超出范围")
		}
		return after.Add(time.Duration(s.IntervalMinutes) * time.Minute), nil
	}
	if mode == "cron" {
		spec, err := parseCanvasCron5(s.Cron)
		if err != nil {
			return time.Time{}, err
		}
		return spec.next(after, loc)
	}
	return time.Time{}, errors.New("定时模式未配置")
}

func canvasScheduleStatePath() string {
	return filepath.Join(appDir(), "state", "canvas-schedule.json")
}

func canvasScheduleLoadLocked() {
	raw, err := os.ReadFile(canvasScheduleStatePath())
	if err == nil && len(raw) > 0 {
		var st map[string]canvasScheduleEntry
		if json.Unmarshal(raw, &st) == nil && st != nil {
			canvasSchedState = st
		} else {
			logMsg("[canvas-schedule] 状态文件解析失败，使用空调度状态")
		}
	}
	canvasSchedLoaded = true
}

func canvasSchedulePersistLocked() {
	raw, err := json.MarshalIndent(canvasSchedState, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(canvasScheduleStatePath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := canvasScheduleStatePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, canvasScheduleStatePath())
}

func canvasScheduleStatus() map[string]canvasScheduleEntry {
	canvasSchedMu.Lock()
	defer canvasSchedMu.Unlock()
	out := make(map[string]canvasScheduleEntry, len(canvasSchedState))
	for k, v := range canvasSchedState {
		out[k] = v
	}
	return out
}

func canvasScheduleWorker(ctx context.Context) {
	canvasSchedMu.Lock()
	canvasScheduleLoadLocked()
	canvasSchedMu.Unlock()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			canvasScheduleTick(ctx, now)
		}
	}
}

func canvasScheduleTick(ctx context.Context, now time.Time) {
	if !moduleEnabledByID("keypointOrchestration") {
		return
	}
	_, flows := keypointConfigHTTP()
	canvasSchedMu.Lock()
	if !canvasSchedLoaded {
		canvasScheduleLoadLocked()
	}
	if canvasSchedState == nil {
		canvasSchedState = map[string]canvasScheduleEntry{}
	}
	if canvasSchedRunning == nil {
		canvasSchedRunning = map[string]bool{}
	}
	seen := map[string]bool{}
	type launch struct {
		flow  CanvasFlow
		sched CanvasSchedule
	}
	var starts []launch
	for _, f := range flows {
		if f.Schedule == nil {
			continue
		}
		seen[f.ID] = true
		sc := *f.Schedule
		if !sc.Enabled {
			continue
		}
		entry := canvasSchedState[f.ID]
		if entry.NextRunAt.IsZero() {
			next, err := canvasScheduleNext(&sc, now)
			if err != nil {
				entry.LastStatus = "failed"
				entry.LastError = "定时配置非法: " + err.Error()
				canvasSchedState[f.ID] = entry
				continue
			}
			entry.NextRunAt = next
			canvasSchedState[f.ID] = entry
			continue
		}
		if now.Before(entry.NextRunAt) {
			continue
		}
		next, err := canvasScheduleNext(&sc, now)
		if err != nil {
			entry.LastStatus = "failed"
			entry.LastError = "无法计算下一次触发: " + err.Error()
			canvasSchedState[f.ID] = entry
			continue
		}
		entry.NextRunAt = next
		if canvasSchedRunning[f.ID] {
			entry.LastStatus = "skipped"
			entry.LastError = "上一轮仍在运行，跳过本次触发"
			canvasSchedState[f.ID] = entry
			canvasSchedMu.Unlock()
			auditLog("CANVAS_SCHEDULE_SKIP", "canvas-scheduler", "flow="+f.ID+" reason=still_running")
			canvasSchedMu.Lock()
			continue
		}
		canvasSchedRunning[f.ID] = true
		entry.LastStatus = "running"
		entry.LastError = ""
		canvasSchedState[f.ID] = entry
		starts = append(starts, launch{flow: cloneCanvasFlow(f), sched: sc})
	}
	// 清理已删除画布的调度状态，避免状态文件无限增长。
	if len(canvasSchedState) > len(seen) {
		for id := range canvasSchedState {
			if !seen[id] {
				delete(canvasSchedState, id)
			}
		}
	}
	canvasSchedulePersistLocked()
	canvasSchedMu.Unlock()

	for _, item := range starts {
		item := item
		auditLog("CANVAS_SCHEDULE_START", "canvas-scheduler", "flow="+item.flow.ID)
		go canvasScheduleExecute(ctx, item.flow, item.sched)
	}
}

func canvasScheduleExecute(parent context.Context, flow CanvasFlow, sched CanvasSchedule) {
	start := time.Now()
	status, errText := "ok", ""
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	goal := strings.TrimSpace(sched.Goal)
	if goal == "" {
		status, errText = "failed", "定时任务 goal 为空"
	} else if blocked, _ := scanInbound(goal); blocked {
		status, errText = "failed", "定时任务 goal 被入站注入检测拦截"
		auditLog("CANVAS_SCHEDULE_SECURITY_BLOCK", "canvas-scheduler", "flow="+flow.ID+" stage=tripwire")
	} else {
		dec := sgClassifyCtx(ctx, goal, "canvas-scheduler")
		if dec.Verdict != sgAllow {
			status, errText = "failed", "定时任务 goal 被安全护栏拦截（"+dec.Reason+"）"
			auditLog("CANVAS_SCHEDULE_SECURITY_BLOCK", "canvas-scheduler", "flow="+flow.ID+" stage=semantic")
		}
	}
	if status == "ok" {
		if valid := validateCanvasFlow(flow); !valid.OK {
			status, errText = "failed", "画布校验未通过: "+strings.Join(valid.Errors, "；")
		} else {
			compiled, cv := compileCanvasFlow(flow, goal, strings.TrimSpace(sched.Persona), strings.TrimSpace(sched.Model))
			if !cv.OK {
				status, errText = "failed", "画布编译失败"
			} else if !keypointStepEnabled(compiled.Keypoint, "agent.plan") {
				status, errText = "failed", "关键点 agent.plan 已关闭，不能运行定时画布"
			} else {
				id := Identity{Name: "canvas-scheduler", Role: "admin", Tenant: tenantDefault}
				out := runCanvasCompiled(ctx, id, compiled, canvasRunRequest{
					CanvasID: flow.ID, Goal: goal, Model: strings.TrimSpace(sched.Model),
					Persona: strings.TrimSpace(sched.Persona), TimeoutSec: 300,
				})
				if out.StageError != "" {
					status, errText = "failed", out.StageError
				} else if out.Result != nil && !out.Result.Passed {
					status, errText = "failed", pickStr(out.Result.Reason, "智能体未通过")
				}
			}
		}
	}
	dur := time.Since(start).Milliseconds()
	canvasSchedMu.Lock()
	entry := canvasSchedState[flow.ID]
	entry.LastRunAt = start
	entry.LastStatus = status
	entry.LastError = truncateCanvasText(errText, 300)
	entry.LastDurationMs = dur
	canvasSchedState[flow.ID] = entry
	delete(canvasSchedRunning, flow.ID)
	canvasSchedulePersistLocked()
	canvasSchedMu.Unlock()
	auditLog("CANVAS_SCHEDULE_DONE", "canvas-scheduler", "flow="+flow.ID+" status="+status+" ms="+strconv.FormatInt(dur, 10))
}
