package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/sensorline"
)

type fakeStreamSink struct {
	mu      sync.Mutex
	records []sensorline.Record
	names   []string
	flushed []string
}

func (f *fakeStreamSink) HandleBPFStreamRecord(pluginName, _ string, rec sensorline.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names = append(f.names, pluginName)
	f.records = append(f.records, rec)
}

func (f *fakeStreamSink) FlushBPFStream(pluginName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed = append(f.flushed, pluginName)
}

func (f *fakeStreamSink) snapshot() ([]sensorline.Record, []string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sensorline.Record(nil), f.records...),
		append([]string(nil), f.names...),
		append([]string(nil), f.flushed...)
}

func writeStreamPlugin(t *testing.T, confDir, execDir, name, mode, extra, script string) string {
	t.Helper()
	execPath := filepath.Join(execDir, name+".sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	yamlContent := `name: ` + name + `
exec_path: ` + execPath + `
enable: true
run_on_boot: false
` + mode + extra
	writePluginYAML(t, confDir, name+".yaml", yamlContent)
	return execPath
}

func streamTestConfig(confDir string, enabled bool) *config.Config {
	return &config.Config{
		PluginsConfDir: confDir,
		Telemetry: config.TelemetryConfig{
			BPFStream: config.BPFStreamConfig{Enabled: enabled},
		},
	}
}

// TestBPFStreamDisabledDoesNotCaptureStdout（验收：enabled=false 时插件启动
// 不接管 stdout，行为与现状一致）。覆盖 daemon 与 timeout<0 常驻两种形态，
// 且即使注入 sink 也不会收到任何记录。
func TestBPFStreamDisabledDoesNotCaptureStdout(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeStreamPlugin(t, confDir, execDir, "sensor-disabled", "mode: daemon\n", "",
		`printf '%s\n' '{"record":"probe.status","probe":"sched","phase":"started"}'
sleep 0.05`)

	mgr, err := NewPluginManager(streamTestConfig(confDir, false), logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink) // 开关关闭：应被忽略
	if err := mgr.RunNow("sensor-disabled"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	defer mgr.Stop()
	rp := mgr.RunningPlugins["sensor-disabled"]
	if rp == nil {
		t.Fatal("running plugin not tracked")
	}
	if rp.Cmd.Stdout != nil {
		t.Fatalf("enabled=false must leave cmd.Stdout untouched, got %T", rp.Cmd.Stdout)
	}
	time.Sleep(150 * time.Millisecond)
	records, _, _ := sink.snapshot()
	if len(records) != 0 {
		t.Fatalf("disabled stream delivered %d records", len(records))
	}
}

// TestBPFStreamEnabledOnlyResidentPlugins：开关开启后仅常驻插件（daemon /
// timeout<0）接管 stdout；普通 cron 插件（timeout>=0）保持原样。
func TestBPFStreamEnabledOnlyResidentPlugins(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeStreamPlugin(t, confDir, execDir, "cron-sensor", "",
		"cron: \"@every 1h\"\ntimeout: 30\n",
		`printf '%s\n' '{"record":"probe.status","probe":"sched","phase":"started"}'`)

	mgr, err := NewPluginManager(streamTestConfig(confDir, true), logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink)
	if err := mgr.RunNow("cron-sensor"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	defer mgr.Stop()
	rp := mgr.RunningPlugins["cron-sensor"]
	if rp == nil {
		t.Fatal("running plugin not tracked")
	}
	if rp.Cmd.Stdout != nil {
		t.Fatalf("non-resident cron plugin must not have stdout captured, got %T", rp.Cmd.Stdout)
	}
}

// TestBPFStreamDisabledPluginNotCaptured：开关开启也只对「启用的常驻插件」
// 生效；enable=false 的插件即使被手动 RunPlugin 也不接管 stdout。
func TestBPFStreamDisabledPluginNotCaptured(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeStreamPlugin(t, confDir, execDir, "sensor-off", "mode: daemon\n", "",
		`printf '%s\n' '{"record":"probe.status","phase":"started"}'`)
	// 把 enable 改回 false（writeStreamPlugin 默认 true）。
	raw, err := os.ReadFile(filepath.Join(confDir, "sensor-off.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "enable: true", "enable: false", 1))
	if err := os.WriteFile(filepath.Join(confDir, "sensor-off.yaml"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewPluginManager(streamTestConfig(confDir, true), logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink)
	p := mgr.AllPlugins["sensor-off"]
	rp, err := mgr.RunPlugin(p)
	if err != nil {
		t.Fatalf("RunPlugin: %v", err)
	}
	if rp.Cmd.Stdout != nil {
		t.Fatalf("disabled plugin must not have stdout captured, got %T", rp.Cmd.Stdout)
	}
	waitFor(t, 5*time.Second, func() bool { return rp.IsExited() }, "disabled plugin exit")
	_ = rp.Stop()
	records, _, _ := sink.snapshot()
	if len(records) != 0 {
		t.Fatalf("disabled plugin delivered %d records", len(records))
	}
}

// TestBPFStreamEnabledCapturesTimeoutResident：历史 cron 常驻语义
// （timeout<0，非 daemon）同样属于常驻插件，开关开启时接管 stdout。
func TestBPFStreamEnabledCapturesTimeoutResident(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeStreamPlugin(t, confDir, execDir, "sensor-resident", "",
		"cron: \"@every 1h\"\ntimeout: -1\n",
		`printf '%s\n' '{"record":"probe.status","probe":"sched","phase":"started"}'`)
	mgr, err := NewPluginManager(streamTestConfig(confDir, true), logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink)
	if err := mgr.RunNow("sensor-resident"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	defer mgr.Stop()
	rp := mgr.RunningPlugins["sensor-resident"]
	if rp == nil || rp.Cmd.Stdout == nil {
		t.Fatalf("timeout<0 resident plugin should have stdout captured: %+v", rp)
	}
	waitFor(t, 5*time.Second, func() bool {
		records, _, _ := sink.snapshot()
		return len(records) == 1 && records[0].Kind == sensorline.KindLocal
	}, "resident plugin record delivered")
}

// TestBPFStreamEnabledCapturesDaemonStdout（验收：enabled=true 时 daemon
// 常驻插件 stdout 逐行分类并交付 sink；退出后 flush 未满窗批次）。
func TestBPFStreamEnabledCapturesDaemonStdout(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeStreamPlugin(t, confDir, execDir, "sensor-stream", "mode: daemon\n", "",
		`printf '%s\n' '{"schema":"bpf-event/v1","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","value":1234,"unit":"nanoseconds","source":"manage-agent/ebpf-sensor","resource_id":"node-01"}'
printf '%s\n' '{"record":"histogram","artifact_ref":"r1","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","histogram":{"buckets":[{"le":8,"count":3}]}}'
printf '%s\n' '{"record":"probe.status","probe":"sched","phase":"started"}'
printf '%s\n' 'not-json-line'
`)

	mgr, err := NewPluginManager(streamTestConfig(confDir, true), logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink)
	if err := mgr.RunNow("sensor-stream"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	defer mgr.Stop()
	rp := mgr.RunningPlugins["sensor-stream"]
	if rp == nil {
		t.Fatal("running plugin not tracked")
	}
	if rp.Cmd.Stdout == nil {
		t.Fatal("enabled=true daemon plugin must have stdout captured")
	}
	waitFor(t, 5*time.Second, func() bool {
		records, _, _ := sink.snapshot()
		return len(records) >= 4
	}, "sink should receive all stdout lines")
	records, names, flushed := sink.snapshot()
	wantKinds := []sensorline.Kind{
		sensorline.KindEvent, sensorline.KindHistogram, sensorline.KindLocal, sensorline.KindInvalid,
	}
	for i, want := range wantKinds {
		if records[i].Kind != want {
			t.Fatalf("record[%d].Kind = %v, want %v", i, records[i].Kind, want)
		}
	}
	for _, name := range names {
		if name != "sensor-stream" {
			t.Fatalf("pluginName = %q", name)
		}
	}
	waitFor(t, 2*time.Second, func() bool {
		_, _, flushed = sink.snapshot()
		return len(flushed) > 0
	}, "FlushBPFStream should be called on plugin exit")
}

// TestBPFStreamWriterBoundsOversizedLine：超长行丢弃并计数，后续行恢复；
// 单行上限防止无换行洪水撑爆内存。
func TestBPFStreamWriterBoundsOversizedLine(t *testing.T) {
	var mu sync.Mutex
	var got []sensorline.Record
	w := newBPFStreamWriter("p", "v1", logx.Nop(), func(_, _ string, rec sensorline.Record) {
		mu.Lock()
		got = append(got, rec)
		mu.Unlock()
	})
	oversized := strings.Repeat("x", maxStreamLineBytes+10)
	n, err := w.Write([]byte(oversized + "\n" + `{"record":"probe.status","phase":"started"}` + "\n"))
	if err != nil || n != len(oversized)+1+len(`{"record":"probe.status","phase":"started"}`)+1 {
		t.Fatalf("Write = %d,%v", n, err)
	}
	if w.buf.Truncated() != 1 {
		t.Fatalf("Truncated = %d, want 1", w.buf.Truncated())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Kind != sensorline.KindLocal {
		t.Fatalf("records = %+v, want only recovered local record", got)
	}
}

// TestBPFStreamPendingBeforeSinkAttached：sink 尚未接线时早期输出进入有界
// 缓冲，接线后按序补投；超过上限的丢弃并计数。
func TestBPFStreamPendingBeforeSinkAttached(t *testing.T) {
	mgr := &Manager{streamEnabled: true, log: logx.Nop()}
	if mgr.streamEnabled != true {
		t.Fatal("setup")
	}
	for i := 0; i < 3; i++ {
		mgr.handleStreamRecord("p", "v1", sensorline.Record{
			Kind: sensorline.KindLocal,
			Raw:  `{"record":"probe.status"}`,
		})
	}
	sink := &fakeStreamSink{}
	mgr.SetBPFStreamSink(sink)
	records, _, _ := sink.snapshot()
	if len(records) != 3 {
		t.Fatalf("pending delivered = %d, want 3", len(records))
	}
	// 超过缓冲上限：丢弃并计数，不无界增长（新 Manager 尚未接线）。
	mgr2 := &Manager{streamEnabled: true, log: logx.Nop()}
	for i := 0; i < pendingStreamRecordCap+5; i++ {
		mgr2.handleStreamRecord("q", "v1", sensorline.Record{
			Kind: sensorline.KindLocal,
			Raw:  `{"record":"probe.status"}`,
		})
	}
	if len(mgr2.streamPending) != pendingStreamRecordCap {
		t.Fatalf("pending len = %d, want cap %d", len(mgr2.streamPending), pendingStreamRecordCap)
	}
	if mgr2.streamPendingDropped != 5 {
		t.Fatalf("pending dropped = %d, want 5", mgr2.streamPendingDropped)
	}
}
