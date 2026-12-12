package heartbeat

import (
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/protocol"
	hbpb "github.com/tuxbuddy/manage-agent/plugins/protocol/heartbeat"
)

// fakeSender 记录心跳帧。
type fakeSender struct {
	mu     sync.Mutex
	frames []*protocol.Frame
}

func (f *fakeSender) SendFrame(frame *protocol.Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frames = append(f.frames, frame)
	return nil
}

func (f *fakeSender) TriggerReconnect(string) {}

func (f *fakeSender) last(t *testing.T) *hbpb.HeartbeatRequest {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.frames) == 0 {
		t.Fatal("no heartbeat frame sent")
	}
	req := &hbpb.HeartbeatRequest{}
	if err := proto.Unmarshal(f.frames[len(f.frames)-1].Payload, req); err != nil {
		t.Fatalf("unmarshal heartbeat: %v", err)
	}
	return req
}

// TestReporter_CarriesConfigVersion 验证心跳带上当前生效配置版本（manage-agent#27）：
// 控制面据此发现「已下发但未生效」的漂移。
func TestReporter_CarriesConfigVersion(t *testing.T) {
	sender := &fakeSender{}
	r := New(sender, 60, 7, logx.Nop())
	r.SetConfigVersionProvider(func() string { return "cfg-v1" })
	r.send()
	if got := sender.last(t).GetConfigVersion(); got != "cfg-v1" {
		t.Fatalf("config_version = %q, want cfg-v1", got)
	}
}

// TestReporter_NoVersionProvider 验证没接线版本来源时该字段为空。
func TestReporter_NoVersionProvider(t *testing.T) {
	sender := &fakeSender{}
	r := New(sender, 60, 7, logx.Nop())
	r.send()
	if got := sender.last(t).GetConfigVersion(); got != "" {
		t.Fatalf("config_version = %q, want empty", got)
	}
}

// TestReporter_IntervalProviderIsHotApplied 验证心跳间隔由 provider 决定：
// 配置热生效后，下一次心跳就按新间隔排期，不需要重连。
func TestReporter_IntervalProviderIsHotApplied(t *testing.T) {
	sender := &fakeSender{}
	r := New(sender, 60, 7, logx.Nop())
	interval := 30 * time.Second
	r.SetIntervalProvider(func() time.Duration { return interval })
	if got := r.currentInterval(); got != 30*time.Second {
		t.Fatalf("interval = %v, want 30s", got)
	}
	interval = 5 * time.Second
	if got := r.currentInterval(); got != 5*time.Second {
		t.Fatalf("interval after hot apply = %v, want 5s", got)
	}
}

// TestReporter_FallsBackToStaticInterval 验证 provider 返回非法值时回落到构造间隔。
func TestReporter_FallsBackToStaticInterval(t *testing.T) {
	sender := &fakeSender{}
	r := New(sender, 60, 7, logx.Nop())
	r.SetIntervalProvider(func() time.Duration { return 0 })
	if got := r.currentInterval(); got != 60*time.Second {
		t.Fatalf("interval = %v, want 60s", got)
	}
}
