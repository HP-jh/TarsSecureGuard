package node

import (
	"context"
	"math/rand"
	"time"

	"tsg/ohos-core/internal/proto"
)

// RunnerOptions controls the persistent polling loop used by `tsg-ohos-core run`.
// The zero value is usable: interval defaults to cfg.IntervalSec (or 10s),
// backoff grows from 1s to 30s, and a single cycle runs when MaxCycles == 1.
type RunnerOptions struct {
	Interval    time.Duration
	MaxCycles   int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
	Jitter      func() float64
	Sleep       func(ctx context.Context, d time.Duration) error
	OnCycle     func(TickOutput)
}

func (o RunnerOptions) normalized(cfg proto.GatewayConfig) RunnerOptions {
	if o.Interval <= 0 {
		sec := cfg.IntervalSec
		if sec < 10 {
			sec = 10
		}
		o.Interval = time.Duration(sec) * time.Second
	}
	if o.BaseBackoff <= 0 {
		o.BaseBackoff = time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 30 * time.Second
	}
	if o.MaxBackoff < o.BaseBackoff {
		o.MaxBackoff = o.BaseBackoff
	}
	if o.Jitter == nil {
		r := rand.New(rand.NewSource(time.Now().UnixNano()))
		o.Jitter = r.Float64
	}
	if o.Sleep == nil {
		o.Sleep = SleepContext
	}
	return o
}

// SleepContext sleeps for d or returns early when ctx is canceled.
func SleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// BackoffDelay returns an exponential backoff for a 1-based attempt with
// +/-20% jitter around the capped delay. jitterValue must be in [0, 1].
func BackoffDelay(attempt int, base, max time.Duration, jitterValue float64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if base <= 0 {
		base = time.Second
	}
	if max < base {
		max = base
	}
	if jitterValue < 0 {
		jitterValue = 0
	}
	if jitterValue > 1 {
		jitterValue = 1
	}
	delay := base
	for i := 1; i < attempt; i++ {
		if delay >= max/2 {
			delay = max
			break
		}
		delay *= 2
	}
	if delay > max {
		delay = max
	}
	factor := 0.8 + 0.4*jitterValue
	jittered := time.Duration(float64(delay) * factor)
	if jittered > max {
		return max
	}
	return jittered
}

// Run performs Tick repeatedly with connection reuse, bounded exponential
// backoff on transient failures, and an immediate stop on 401/404 (auth or
// collaboration surface disabled). It returns the last runtime state.
func Run(ctx context.Context, client *Client, store PendingStore, cfg proto.GatewayConfig, state proto.RuntimeState, opts RunnerOptions) proto.RuntimeState {
	opts = opts.normalized(cfg)
	state = ensureSlices(state)
	state.Running = true
	failures := 0
	cycles := 0
	reason := "max-cycles"

	for {
		if err := ctx.Err(); err != nil {
			reason = "context-canceled"
			break
		}
		out := Tick(ctx, client, store, TickInput{Config: cfg, State: state})
		cycles++
		state = out.State
		if opts.OnCycle != nil {
			opts.OnCycle(out)
		}
		if !out.OK && (out.StatusCode == 401 || out.StatusCode == 404) {
			state.Running = false
			state.Logs = proto.AppendLog(state.Logs, "收到不可恢复错误，常驻循环停止")
			reason = "fatal-status"
			break
		}
		if opts.MaxCycles > 0 && cycles >= opts.MaxCycles {
			reason = "max-cycles"
			break
		}
		wait := opts.Interval
		if out.OK {
			failures = 0
		} else {
			failures++
			wait = BackoffDelay(failures, opts.BaseBackoff, opts.MaxBackoff, opts.Jitter())
		}
		if err := opts.Sleep(ctx, wait); err != nil {
			reason = "context-canceled"
			break
		}
	}
	if ctx.Err() != nil {
		reason = "context-canceled"
		state.Running = false
	}
	state.Logs = proto.AppendLog(state.Logs, "常驻循环结束（"+reason+"）")
	return state
}
