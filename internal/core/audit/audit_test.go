package audit

import (
	"strings"
	"testing"
)

func collect() (*Fanout, *[]string) {
	var got []string
	sinks := []Sink{
		SinkFunc{N: "a", F: func(e Event) { got = append(got, "a:"+e.Action) }},
		nil,
		SinkFunc{N: "b", F: func(e Event) { got = append(got, "b:"+e.Action) }},
	}
	return NewFanout(sinks, nil), &got
}

func TestFanoutOrderAndNilSkip(t *testing.T) {
	f, got := collect()
	f.Emit(Event{Action: "X"})
	if strings.Join(*got, ",") != "a:X,b:X" {
		t.Fatalf("分发顺序/跳过 nil 不对：%v", *got)
	}
	if names := f.Names(); strings.Join(names, ",") != "a,b" {
		t.Fatalf("Names = %v", names)
	}
}

// 一个通道 panic 不能拖垮后续通道，也不能把 panic 抛给调用方。
func TestFanoutIsolatesPanic(t *testing.T) {
	var got []string
	var reported []string
	f := NewFanout([]Sink{
		SinkFunc{N: "boom", F: func(e Event) { panic("磁盘满了") }},
		SinkFunc{N: "ok", F: func(e Event) { got = append(got, "ok") }},
	}, func(name string, r any) { reported = append(reported, name) })

	f.Emit(Event{Action: "X"})

	if len(got) != 1 {
		t.Fatalf("panic 后的通道没有执行：%v", got)
	}
	if len(reported) != 1 || reported[0] != "boom" {
		t.Fatalf("panic 未被上报：%v", reported)
	}
}

// nil 分发器（未装配）不得 panic。
func TestNilFanoutNoop(t *testing.T) {
	var f *Fanout
	f.Emit(Event{Action: "X"})
	if f.Names() != nil {
		t.Fatal("nil Fanout 应返回 nil 名字")
	}
}

func TestSafeFillsTime(t *testing.T) {
	e := Event{Action: "X"}.Safe()
	if e.Time.IsZero() {
		t.Fatal("Safe 应补齐时间")
	}
}
