package taskrunner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// fileExists 报告路径是否存在。
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// backdateSpoolFile 把 spool 文件的 mtime 与文件名时间戳拨回 delta
// （负值=过去），用于保留期测试。
func backdateSpoolFile(t *testing.T, path string, delta time.Duration) {
	t.Helper()
	when := time.Now().Add(delta)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	// 文件名前缀（unix 纳秒）是保留期扫描的依据，同步改名。
	base := filepath.Base(path)
	idx := strings.IndexByte(base, '_')
	if idx <= 0 {
		t.Fatalf("bad spool name: %s", base)
	}
	newName := fmt.Sprintf("%019d%s", when.UnixNano(), base[idx:])
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), newName)); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

// captureHandler 是一个把日志行收进内存的 slog.Handler（断言 warn 事件用）。
type captureHandler struct {
	mu    sync.Mutex
	lines []string
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" ")
		b.WriteString(a.Key)
		b.WriteString("=")
		b.WriteString(a.Value.String())
		return true
	})
	h.mu.Lock()
	h.lines = append(h.lines, b.String())
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureHandler) has(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, line := range h.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// newCaptureLogger 返回 (logx.Logger, 捕获器)：logger 输出进捕获器，
// 测试用 has() 断言 warn 事件发生。
func newCaptureLogger() (*captureHandler, logx.Logger) {
	h := &captureHandler{}
	return h, logx.NewSlogLogger("spool-test", logx.WithHandler(h), logx.WithLevel(logx.LevelWarn))
}

// TestSpool_PersistAndReplay_HappyPath 落盘一条 report → Replay 用一个
// 捕获 sender 读回 → 文件被删。
func TestSpool_PersistAndReplay_HappyPath(t *testing.T) {
	dir := t.TempDir()
	s, err := NewReportSpool(dir, nil)
	if err != nil {
		t.Fatalf("NewReportSpool: %v", err)
	}
	rpt := Report{Status: StatusSuccess, ExitCode: 0, OutputPreview: "hi"}
	path, err := s.Persist("t-1", 42, rpt)
	if err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file should exist: %v", err)
	}

	var got []Report
	ok, fail, err := s.Replay(context.Background(),
		func(_ context.Context, taskID string, agentID uint64, r Report) error {
			if taskID != "t-1" || agentID != 42 {
				t.Fatalf("unexpected target: task=%q agent=%d", taskID, agentID)
			}
			got = append(got, r)
			return nil
		})
	if err != nil || ok != 1 || fail != 0 {
		t.Fatalf("replay: ok=%d fail=%d err=%v", ok, fail, err)
	}
	if len(got) != 1 || got[0].OutputPreview != "hi" {
		t.Fatalf("got = %+v", got)
	}
	// 文件应已删除。
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should be removed after replay, err=%v", err)
	}
}

// TestSpool_ReplayPreservesOrder 多条 Persist 间隔纳秒级；Replay 必须按
// 保存时间升序送给 sender。
func TestSpool_ReplayPreservesOrder(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	for i := 0; i < 5; i++ {
		if _, err := s.Persist("task", uint64(i), Report{Status: StatusSuccess}); err != nil {
			t.Fatalf("persist: %v", err)
		}
	}
	var seenAgents []uint64
	ok, _, err := s.Replay(context.Background(),
		func(_ context.Context, _ string, agentID uint64, _ Report) error {
			seenAgents = append(seenAgents, agentID)
			return nil
		})
	if err != nil || ok != 5 {
		t.Fatalf("replay ok=%d err=%v", ok, err)
	}
	for i, a := range seenAgents {
		if int(a) != i {
			t.Fatalf("order broken at idx %d: %v", i, seenAgents)
		}
	}
}

// TestSpool_SendFailKeepsFile 发送失败的文件应保留在盘上，fail 计数 +1。
func TestSpool_SendFailKeepsFile(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	_, _ = s.Persist("task", 1, Report{Status: StatusSuccess})
	sendErr := errors.New("transport down")
	ok, fail, err := s.Replay(context.Background(),
		func(context.Context, string, uint64, Report) error { return sendErr })
	if ok != 0 || fail != 1 {
		t.Fatalf("ok=%d fail=%d", ok, fail)
	}
	if !errors.Is(err, sendErr) {
		t.Fatalf("err should be sendErr, got %v", err)
	}
	// 文件仍在。
	entries, _ := os.ReadDir(s.dir)
	jsonCount := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			jsonCount++
		}
	}
	if jsonCount != 1 {
		t.Fatalf("json files = %d, want 1", jsonCount)
	}
}

// TestSpool_CorruptFileQuarantined 坏 JSON 应被挪到 .corrupt，不阻塞后续。
func TestSpool_CorruptFileQuarantined(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "00000000000000_bad_0_zz.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0644); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	s, _ := NewReportSpool(dir, nil)
	// 同时写一条好的。
	_, _ = s.Persist("good", 7, Report{Status: StatusSuccess})
	var okCount int
	_, fail, _ := s.Replay(context.Background(),
		func(context.Context, string, uint64, Report) error {
			okCount++
			return nil
		})
	if okCount != 1 {
		t.Fatalf("good record not delivered: %d", okCount)
	}
	if fail != 1 {
		t.Fatalf("bad record not counted as fail: %d", fail)
	}
	if _, err := os.Stat(bad + ".corrupt"); err != nil {
		t.Fatalf("expected .corrupt: %v", err)
	}
}

// TestSpool_DirCreatedOnInit 即使 dir 不存在，NewReportSpool 也应 mkdir。
func TestSpool_DirCreatedOnInit(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b", "c")
	if _, err := NewReportSpool(nested, nil); err != nil {
		t.Fatalf("init: %v", err)
	}
	if info, err := os.Stat(nested); err != nil || !info.IsDir() {
		t.Fatalf("nested dir not created: %v", err)
	}
}

// TestSpool_PersistTwiceAndReplayBoth 同 (task, agent) 连续写两次应各生
// 成独立文件并 Replay 两次（task-manager 侧由幂等约束去重）。
func TestSpool_PersistTwiceAndReplayBoth(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	_, _ = s.Persist("t", 1, Report{Status: StatusSuccess, OutputPreview: "a"})
	_, _ = s.Persist("t", 1, Report{Status: StatusSuccess, OutputPreview: "b"})
	var outs []string
	ok, _, _ := s.Replay(context.Background(),
		func(_ context.Context, _ string, _ uint64, r Report) error {
			outs = append(outs, r.OutputPreview)
			return nil
		})
	if ok != 2 || len(outs) != 2 {
		t.Fatalf("expected 2 records; ok=%d outs=%v", ok, outs)
	}
}

// TestSpool_NilDirRejected 空 dir 参数应直接 error。
func TestSpool_NilDirRejected(t *testing.T) {
	if _, err := NewReportSpool("", nil); err == nil {
		t.Fatal("expected error on empty dir")
	}
}

// --- #42：容量上限、超限策略、水位、保留期与丢弃计数 ---

// spoolJSONSize 估算一条 Persist 记录的落盘字节数（结构近似，仅用于
// 构造接近上限的场景；精确断言以 Stats 的相对变化为准）。
func mustPersist(t *testing.T, s *ReportSpool, taskID string) string {
	t.Helper()
	path, err := s.Persist(taskID, 42, Report{Status: StatusSuccess, OutputPreview: "payload"})
	if err != nil {
		t.Fatalf("Persist(%s): %v", taskID, err)
	}
	return path
}

// TestSpool_CapEntriesEvictsOldest 验证条数上限：超出部分按时间序淘汰
// 最旧，evicted_total 增长，目录内文件数不超上限（#42 验收）。
func TestSpool_CapEntriesEvictsOldest(t *testing.T) {
	s, err := NewReportSpoolWithLimits(t.TempDir(), SpoolLimits{MaxEntries: 3}, nil)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	paths := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		paths = append(paths, mustPersist(t, s, fmt.Sprintf("task-%d", i)))
		// 保证文件名时间戳严格递增（纳秒粒度在部分文件系统上可能相同）。
		time.Sleep(2 * time.Millisecond)
	}
	st := s.Stats()
	if st.UsedEntries != 3 {
		t.Fatalf("used_entries = %d, want 3", st.UsedEntries)
	}
	if st.EvictedTotal != 2 {
		t.Fatalf("evicted_total = %d, want 2", st.EvictedTotal)
	}
	if st.LimitEntries != 3 {
		t.Fatalf("limit_entries = %d, want 3", st.LimitEntries)
	}
	// 最旧的两条已被淘汰。
	if fileExists(paths[0]) || fileExists(paths[1]) {
		t.Fatalf("oldest files should be evicted: %s, %s", paths[0], paths[1])
	}
	if !fileExists(paths[4]) {
		t.Fatalf("newest file should exist: %s", paths[4])
	}
}

// TestSpool_CapBytesEvictsOldest 验证字节上限淘汰最旧。
func TestSpool_CapBytesEvictsOldest(t *testing.T) {
	s, err := NewReportSpoolWithLimits(t.TempDir(), SpoolLimits{MaxBytes: 4096}, nil)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	// 持续写入直到触发淘汰。
	for i := 0; i < 30; i++ {
		_, err := s.Persist(fmt.Sprintf("task-%d", i), 42,
			Report{Status: StatusSuccess, OutputPreview: strings.Repeat("x", 500)})
		if err != nil {
			t.Fatalf("Persist %d: %v", i, err)
		}
	}
	st := s.Stats()
	if st.UsedBytes > 4096 {
		t.Fatalf("used_bytes = %d, want <= 4096", st.UsedBytes)
	}
	if st.EvictedTotal == 0 {
		t.Fatal("evicted_total should be > 0 after hitting byte cap")
	}
	if st.LimitBytes != 4096 {
		t.Fatalf("limit_bytes = %d, want 4096", st.LimitBytes)
	}
}

// TestSpool_RecordExceedsCapRejected 验证单条记录超过字节上限时的
// 拒绝写入策略：返回 error 且 dropped_total 增长（#42：淘汰整个目录
// 也放不下 → 拒绝而不是写爆磁盘）。
func TestSpool_RecordExceedsCapRejected(t *testing.T) {
	s, err := NewReportSpoolWithLimits(t.TempDir(), SpoolLimits{MaxBytes: 64}, nil)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	// 记录序列化后远超 64 字节。
	_, err = s.Persist("big", 42, Report{Status: StatusSuccess, OutputPreview: strings.Repeat("y", 500)})
	if err == nil {
		t.Fatal("Persist should be rejected when record exceeds MaxBytes")
	}
	st := s.Stats()
	if st.DroppedTotal != 1 {
		t.Fatalf("dropped_total = %d, want 1", st.DroppedTotal)
	}
	if st.UsedEntries != 0 {
		t.Fatalf("used_entries = %d, want 0", st.UsedEntries)
	}
}

// TestSpool_DiskWriteErrorCounted 验证磁盘写失败（目录只读模拟写满/
// 权限错误）计入 dropped_total 并显式返回 error，绝不静默（#42 验收）。
func TestSpool_DiskWriteErrorCounted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions; skip write-error simulation")
	}
	dir := t.TempDir()
	s, err := NewReportSpool(dir, nil)
	if err != nil {
		t.Fatalf("NewReportSpool: %v", err)
	}
	// 先存一条正常记录，确认基线。
	mustPersist(t, s, "baseline")
	if got := s.Stats().UsedEntries; got != 1 {
		t.Fatalf("baseline used_entries = %d, want 1", got)
	}
	// 目录改只写失败：chmod 去掉写位。
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(dir, 0o755) // 确保 TempDir 清理不报错

	if _, err := s.Persist("blocked", 42, Report{Status: StatusSuccess}); err == nil {
		t.Fatal("Persist into read-only dir should fail")
	}
	st := s.Stats()
	if st.DroppedTotal != 1 {
		t.Fatalf("dropped_total = %d, want 1 (write error must be counted)", st.DroppedTotal)
	}
	if st.UsedEntries != 1 {
		t.Fatalf("used_entries = %d, want 1 (failed write must not count)", st.UsedEntries)
	}
}

// TestSpool_WatermarkWarn 验证水位告警：用量跨过 80% 阈值时 Stats 的
// watermark 置位（心跳/指标带出），并打 warn 日志（#42 验收）。
func TestSpool_WatermarkWarn(t *testing.T) {
	cap, log := newCaptureLogger()
	s, err := NewReportSpoolWithLimits(t.TempDir(), SpoolLimits{MaxEntries: 5}, log)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	if s.Stats().Watermark {
		t.Fatal("watermark should be false when empty")
	}
	// 3/5 = 60% < 80%：未达阈值。
	for i := 0; i < 3; i++ {
		mustPersist(t, s, fmt.Sprintf("w-%d", i))
		time.Sleep(2 * time.Millisecond)
	}
	if s.Stats().Watermark {
		t.Fatal("watermark should be false at 60%")
	}
	// 第 4 条 = 80%：达阈值。
	mustPersist(t, s, "w-4")
	if !s.Stats().Watermark {
		t.Fatal("watermark should be true at 80%")
	}
	if !cap.has("report spool watermark reached") {
		t.Fatal("watermark warn log missing")
	}
	// 补发清空后回落到阈值以下 → watermark 清位（Stats 每次读取重算）。
	ok, _, err := s.Replay(context.Background(),
		func(context.Context, string, uint64, Report) error { return nil })
	if err != nil || ok == 0 {
		t.Fatalf("replay: ok=%d err=%v", ok, err)
	}
	if s.Stats().Watermark {
		t.Fatal("watermark should clear after drain below threshold")
	}
}

// TestSpool_RetentionSweep 验证保留期：超过 retain_sec 的文件在下一次
// Persist 前被清除并计入 evicted_total（#42 保留期口径）。
func TestSpool_RetentionSweep(t *testing.T) {
	dir := t.TempDir()
	s, err := NewReportSpoolWithLimits(dir, SpoolLimits{RetainSec: 1}, nil)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	old := mustPersist(t, s, "old-record")
	// 把文件时间戳拨回 2 小时前（文件名前缀即 unix 纳秒）。
	backdateSpoolFile(t, old, -2*time.Hour)

	mustPersist(t, s, "new-record") // 触发保留期清扫
	if fileExists(old) {
		t.Fatalf("expired file should be swept: %s", old)
	}
	st := s.Stats()
	if st.UsedEntries != 1 {
		t.Fatalf("used_entries = %d, want 1 (only new record left)", st.UsedEntries)
	}
	if st.EvictedTotal != 1 {
		t.Fatalf("evicted_total = %d, want 1 (retention sweep)", st.EvictedTotal)
	}
	if st.RetainSec != 1 {
		t.Fatalf("retain_sec = %d, want 1", st.RetainSec)
	}
}

// TestSpool_StatsRegisteredInHeartbeat 验证构造即自注册心跳统计源
// （#42：控制面随心跳可查询）。
func TestSpool_StatsRegisteredInHeartbeat(t *testing.T) {
	s, err := NewReportSpoolWithLimits(t.TempDir(), SpoolLimits{MaxEntries: 42}, nil)
	if err != nil {
		t.Fatalf("NewReportSpoolWithLimits: %v", err)
	}
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismReportSpool) })

	var found *heartbeat.MechanismStats
	for _, st := range heartbeat.SnapshotStats() {
		if st.Mechanism == heartbeat.MechanismReportSpool {
			st := st
			found = &st
		}
	}
	if found == nil {
		t.Fatal("report_spool not registered in heartbeat snapshot")
	}
	if found.LimitEntries != 42 {
		t.Fatalf("limit_entries = %d, want 42", found.LimitEntries)
	}
	_ = s
}
