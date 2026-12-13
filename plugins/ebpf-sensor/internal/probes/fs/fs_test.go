package fs

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
)

// fakeEmitter 捕获探针发射的全部记录（fs 探针只用 EmitSensorRecord，
// 其余接口形状满足 probes.Emitter 即可）。
type fakeEmitter struct {
	records []map[string]any
}

func (f *fakeEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	return nil
}

func (f *fakeEmitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extra map[string]any) error {
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	return nil
}

func (f *fakeEmitter) EmitSensorRecord(name string, fields map[string]any) error {
	rec := map[string]any{"record": name}
	for k, v := range fields {
		rec[k] = v
	}
	f.records = append(f.records, rec)
	return nil
}

// recordOf 取指定名称的记录。
func (f *fakeEmitter) recordOf(name string) map[string]any {
	for _, r := range f.records {
		if r["record"] == name {
			return r
		}
	}
	return nil
}

// encodeErrorEvent 构造与 C 侧 fs_error_event 布局一致的原始样本。
func encodeErrorEvent(t *testing.T, evt ErrorEvent) []byte {
	t.Helper()
	raw := make([]byte, errorEventSize)
	bo := binary.LittleEndian
	bo.PutUint64(raw[0:8], evt.TsNS)
	bo.PutUint32(raw[8:12], evt.Dev)
	bo.PutUint32(raw[12:16], evt.Line)
	copy(raw[16:48], evt.Function)
	copy(raw[48:64], evt.Comm)
	return raw
}

// TestDecodeErrorEventLayout 校验明细事件解码与 golden 形态（与 C 结构
// 逐字段对应）；长度漂移必须显式报错。
func TestDecodeErrorEventLayout(t *testing.T) {
	evt := ErrorEvent{
		TsNS: 987654321, Dev: (8 << 20) | 1, Line: 1234,
		Function: "ext4_check_descriptors", Comm: "mount",
	}
	got, err := decodeErrorEvent(encodeErrorEvent(t, evt))
	if err != nil {
		t.Fatalf("decodeErrorEvent: %v", err)
	}
	if got != evt {
		t.Fatalf("往返不一致: %+v vs %+v", got, evt)
	}
	if _, err := decodeErrorEvent(make([]byte, errorEventSize-1)); err == nil {
		t.Fatal("长度漂移应报错")
	}
	// NUL 截断：function/comm 字段尾部补零即截断。
	raw := encodeErrorEvent(t, ErrorEvent{Function: "f\x00nul", Comm: "c\x00omm"})
	got, err = decodeErrorEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Function != "f" || got.Comm != "c" {
		t.Fatalf("NUL 截断失败: %+v", got)
	}
}

// TestReconcileDev 校验交叉验证判定矩阵：相等=valid；任何对不上/无法
// 验证=degraded + 结构化原因（绝不静默）。
func TestReconcileDev(t *testing.T) {
	cases := []struct {
		name string
		in   reconcileInput
		want string // 期望 quality；degraded 时附 reason 关键字
		sub  string
	}{
		{
			name: "tracepoint 与 sysfs 增量一致",
			in:   reconcileInput{TraceErrs: 3, SysfsDiff: 3, HasDiff: true, BaselineOK: true},
			want: features.QualityValid,
		},
		{
			name: "sysfs 不可读",
			in:   reconcileInput{TraceErrs: 1, SysfsErr: "open /sys/fs/ext4: no such file"},
			want: qualityDegraded, sub: "不可用",
		},
		{
			name: "首窗口基线未建立",
			in:   reconcileInput{TraceErrs: 2, BaselineOK: false},
			want: qualityDegraded, sub: "基线未建立",
		},
		{
			name: "该设备无 sysfs 基线",
			in:   reconcileInput{TraceErrs: 2, HasDiff: false, BaselineOK: true},
			want: qualityDegraded, sub: "基线",
		},
		{
			name: "计数回退（重挂载）",
			in:   reconcileInput{TraceErrs: 1, HasDiff: true, SysfsReset: true, BaselineOK: true},
			want: qualityDegraded, sub: "回退",
		},
		{
			name: "tracepoint 与 sysfs 对不上",
			in:   reconcileInput{TraceErrs: 5, SysfsDiff: 3, HasDiff: true, BaselineOK: true},
			want: qualityDegraded, sub: "≠",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := reconcileDev(c.in)
			if got.Quality != c.want {
				t.Fatalf("quality = %q, want %q（reason=%q）", got.Quality, c.want, got.Reason)
			}
			if c.want == qualityDegraded {
				if got.Reason == "" {
					t.Fatal("degraded 必须带 reason")
				}
				if c.sub != "" && !strings.Contains(got.Reason, c.sub) {
					t.Fatalf("reason %q 缺少 %q", got.Reason, c.sub)
				}
			}
		})
	}
}

// TestEmitWindowQuietWhenClean：无错误窗口不发射 fs.errors（出现即上报，
// 零错误窗口不刷记录）。
func TestEmitWindowQuietWhenClean(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		DevErrs:     map[uint32]uint64{},
		SysfsDiff:   map[uint32]uint64{},
		SysfsReset:  map[uint32]bool{},
		HadBaseline: true,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if fe.recordOf("fs.errors") != nil {
		t.Fatal("无错误窗口不应发射 fs.errors")
	}
}

// TestEmitWindowReconciled：tracepoint 与 sysfs 增量一致 → quality=valid
// 且带 per_dev 聚合；同时发射仅在有错误时发生。
func TestEmitWindowReconciled(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	dev := uint32((8 << 20) | 1)
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		DevErrs:     map[uint32]uint64{dev: 3},
		Counters:    fsFsCounters{Errors: 3, Emitted: 2, Dropped: 1},
		SysfsDiff:   map[uint32]uint64{dev: 3},
		SysfsReset:  map[uint32]bool{},
		HadBaseline: true,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	rec := fe.recordOf("fs.errors")
	if rec == nil {
		t.Fatal("应发射 fs.errors")
	}
	if rec["errors"] != uint64(3) || rec["quality"] != features.QualityValid {
		t.Fatalf("汇总错误: %+v", rec)
	}
	if rec["detail_emitted"] != uint64(2) || rec["detail_dropped"] != uint64(1) {
		t.Fatalf("明细计数应透传: %+v", rec)
	}
	if _, ok := rec["degraded_reason"]; ok {
		t.Fatalf("对得上不应有 degraded_reason: %+v", rec)
	}
	perDev, ok := rec["per_dev"].([]map[string]any)
	if !ok || len(perDev) != 1 {
		t.Fatalf("per_dev 应 1 条: %+v", rec)
	}
	if perDev[0]["dev"] != "8:1" || perDev[0]["errors"] != uint64(3) ||
		perDev[0]["quality"] != features.QualityValid {
		t.Fatalf("per_dev 条目错误: %+v", perDev[0])
	}
}

// TestEmitWindowReconcileMismatch：sysfs 对不上 → 整体 degraded 且
// per_dev 带结构化原因（tracepoint+N ≠ sysfs 增量+M）。
func TestEmitWindowReconcileMismatch(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	dev := uint32((8 << 20) | 1)
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		DevErrs:     map[uint32]uint64{dev: 5},
		SysfsDiff:   map[uint32]uint64{dev: 3},
		SysfsReset:  map[uint32]bool{},
		HadBaseline: true,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	rec := fe.recordOf("fs.errors")
	if rec == nil {
		t.Fatal("应发射 fs.errors")
	}
	if rec["quality"] != qualityDegraded {
		t.Fatalf("对不上应 degraded: %+v", rec)
	}
	reason, _ := rec["degraded_reason"].(string)
	if !strings.Contains(reason, "5") || !strings.Contains(reason, "3") {
		t.Fatalf("degraded_reason 应含两侧计数: %q", reason)
	}
	perDev := rec["per_dev"].([]map[string]any)
	if perDev[0]["quality"] != qualityDegraded {
		t.Fatalf("per_dev 应 degraded: %+v", perDev[0])
	}
}

// TestEmitWindowSysfsUnavailable：sysfs 读不到 → 照发但整体 degraded +
// 原因（不伪造 valid，也不静默丢数据）。
func TestEmitWindowSysfsUnavailable(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	dev := uint32((8 << 20) | 1)
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		DevErrs:     map[uint32]uint64{dev: 1},
		SysfsErr:    "open /sys/fs/ext4: permission denied",
		SysfsReset:  map[uint32]bool{},
		HadBaseline: true,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	rec := fe.recordOf("fs.errors")
	if rec == nil || rec["quality"] != qualityDegraded {
		t.Fatalf("sysfs 不可用应 degraded: %+v", rec)
	}
	if reason, _ := rec["degraded_reason"].(string); !strings.Contains(reason, "permission denied") {
		t.Fatalf("reason 应透传底层错误: %v", rec["degraded_reason"])
	}
}

// TestEmitWindowSysfsOnlyError：sysfs 有增量但 tracepoint 计 0（探针
// 漏计/tracepoint 丢失）同样必须显式降级——反向不一致也不放过。
func TestEmitWindowSysfsOnlyError(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	dev := uint32((8 << 20) | 1)
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		DevErrs:     map[uint32]uint64{},
		SysfsDiff:   map[uint32]uint64{dev: 2},
		SysfsReset:  map[uint32]bool{},
		HadBaseline: true,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	rec := fe.recordOf("fs.errors")
	if rec == nil {
		t.Fatal("sysfs 单侧有错误也应发射")
	}
	if rec["errors"] != uint64(0) || rec["quality"] != qualityDegraded {
		t.Fatalf("tracepoint=0 而 sysfs>0 应 degraded: %+v", rec)
	}
}

// TestCheckDecision 校验能力决策（与 blockio 同款三件套）。
func TestCheckDecision(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 0, "agent-b1")

	bad := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: false, Detail: "denied"},
		{Name: features.CheckRingbuf, OK: false, Detail: "missing"},
	}}
	if d := p.Check(bad); d.Enabled || !strings.Contains(d.Reason, "prog_tracepoint") {
		t.Fatalf("能力不足应禁用：%+v", d)
	}

	good := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: true, Detail: "ok"},
	}}
	d := p.Check(good)
	if !d.Enabled || d.Transport != features.TransportRingbuf {
		t.Fatalf("能力齐备应启用且走 ringbuf：%+v", d)
	}
}

// TestFormatDev 校验 dev_t 编码解析。
func TestFormatDev(t *testing.T) {
	if got := formatDev((8 << 20) | 1); got != "8:1" {
		t.Fatalf("formatDev = %q", got)
	}
	if got := formatDev((254 << 20) | 4096); got != "254:4096" {
		t.Fatalf("formatDev = %q", got)
	}
}

// TestReadExt4ErrorCountsErrOnNonLinux：sysfs 路径不存在（macOS/CI 容器）
// 必须返回结构化 error（交叉验证源缺失 → 探针显式降级，不装作有基线）。
func TestReadExt4ErrorCountsErrOnNonLinux(t *testing.T) {
	if _, err := readExt4ErrorCounts(); err == nil {
		// Linux 上若真有 /sys/fs/ext4 则跳过（本机可能挂了 ext4）。
		t.Skip("host has /sys/fs/ext4; skip negative test")
	}
}
