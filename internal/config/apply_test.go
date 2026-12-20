package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestApplier 造一个带默认热生效登记的应用器。
func newTestApplier(t *testing.T) (*Applier, *[]string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	base := []byte("log:\n  level: info\n")
	if err := os.WriteFile(path, base, 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	cfg, err := Parse(base)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	a := NewApplier(path, cfg)
	applied := &[]string{}
	a.RegisterHot("log.level", func(newCfg, oldCfg *Config) error {
		*applied = append(*applied, "log.level")
		return nil
	})
	return a, applied, path
}

// TestApplier_HotFieldApplied 覆盖「变更已热生效」的主路径。
func TestApplier_HotFieldApplied(t *testing.T) {
	a, applied, path := newTestApplier(t)

	newCfg := []byte("log:\n  level: debug\n")
	res := a.Apply(newCfg)
	if res.Status != ApplyStatusApplied {
		t.Fatalf("status = %s, want APPLIED (reason=%q)", res.Status, res.Reason)
	}
	if len(res.AppliedFields) != 1 || res.AppliedFields[0] != "log.level" {
		t.Fatalf("applied_fields = %v, want [log.level]", res.AppliedFields)
	}
	if len(res.PendingRestartFields) != 0 {
		t.Fatalf("pending_restart_fields = %v, want empty", res.PendingRestartFields)
	}
	if res.Version == "" {
		t.Fatalf("version not advanced: %q", res.Version)
	}
	if len(*applied) != 1 {
		t.Fatalf("hot applier calls = %d, want 1", len(*applied))
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(newCfg) {
		t.Fatalf("config file not persisted: %q err=%v", got, err)
	}
	if a.Version() != res.Version {
		t.Fatalf("applier version = %q, want %q", a.Version(), res.Version)
	}
}

// TestApplier_PendingRestart 覆盖「部分变更只能重启才生效」。
func TestApplier_PendingRestart(t *testing.T) {
	a, _, path := newTestApplier(t)

	// gateway_addrs 字段已随旧 TCP 模式移除（#124）；改用同样未登记
	// 热更的 data_dir 验证「未登记 → 待重启」语义保持不变。
	newCfg := []byte("log:\n  level: info\ndata_dir: /tmp/agent-data-new\n")
	res := a.Apply(newCfg)
	if res.Status != ApplyStatusPendingRestart {
		t.Fatalf("status = %s, want PENDING_RESTART (reason=%q)", res.Status, res.Reason)
	}
	found := false
	for _, f := range res.PendingRestartFields {
		if strings.Contains(f, "data_dir") {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending_restart_fields = %v, want containing data_dir", res.PendingRestartFields)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(newCfg) {
		t.Fatalf("config file not persisted: %q err=%v", got, err)
	}
}

// TestApplier_RejectedKeepsFileAndRuntime 覆盖「被拒绝」：磁盘与运行态都不动。
func TestApplier_RejectedKeepsFileAndRuntime(t *testing.T) {
	a, applied, path := newTestApplier(t)
	before := a.Version()

	res := a.Apply([]byte("log: [this is not a mapping\n"))
	if res.Status != ApplyStatusRejected {
		t.Fatalf("status = %s, want REJECTED", res.Status)
	}
	if res.RejectKind != RejectKindParse {
		t.Fatalf("reject_kind = %q, want %q", res.RejectKind, RejectKindParse)
	}
	if len(*applied) != 0 {
		t.Fatalf("hot applier must not run on rejected config, calls = %d", len(*applied))
	}
	if a.Version() != before {
		t.Fatalf("version changed on rejected config: %q -> %q", before, a.Version())
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "log:\n  level: info\n" {
		t.Fatalf("config file must stay untouched, got %q err=%v", got, err)
	}
}

// TestApplier_HotApplyFailureRollsBack 覆盖「热生效失败 → 回滚 → 拒绝」。
func TestApplier_HotApplyFailureRollsBack(t *testing.T) {
	a, _, path := newTestApplier(t)
	// 记录每次热生效收到的目标日志级别：正向应用是 debug，回滚应把它还原成 info。
	var levels []string
	a.RegisterHot("log.level", func(newCfg, oldCfg *Config) error {
		levels = append(levels, newCfg.Log.Level)
		return nil
	})
	// 失败字段按字典序排在 log.level 之后：先应用成功的字段，再撞上失败，
	// 才能验证「已应用的字段被回滚」。
	a.RegisterHot("taskrunner.workdir_ttl_sec", func(newCfg, oldCfg *Config) error {
		if newCfg.Taskrunner.WorkDirTTLSec == 3600 {
			return errTest // 正向应用：故意失败
		}
		return nil
	})

	res := a.Apply([]byte("log:\n  level: debug\ntaskrunner:\n  workdir_ttl_sec: 3600\n"))
	if res.Status != ApplyStatusRejected {
		t.Fatalf("status = %s, want REJECTED", res.Status)
	}
	if res.RejectKind != RejectKindApply {
		t.Fatalf("reject_kind = %q, want %q", res.RejectKind, RejectKindApply)
	}
	if len(levels) != 2 || levels[0] != "debug" || levels[1] != "info" {
		t.Fatalf("hot apply sequence = %v, want [debug info] (forward then rollback)", levels)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "log:\n  level: info\n" {
		t.Fatalf("rejected config must not be persisted, got %q err=%v", got, err)
	}
}

// TestApplier_PersistFailureRollsBack 覆盖「落盘失败 → 回滚 → 拒绝」。
func TestApplier_PersistFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	// 把配置文件路径指向一个目录：写 tmp 会成功，rename 到目录上会失败。
	path := filepath.Join(dir, "config.yaml")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	base := []byte("log:\n  level: info\n")
	cfg, err := Parse(base)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	a := NewApplier(path, cfg)
	var rollbackCalls int
	a.RegisterHot("log.level", func(newCfg, oldCfg *Config) error {
		if newCfg.Log.Level == oldCfg.Log.Level {
			rollbackCalls++
		}
		return nil
	})

	res := a.Apply([]byte("log:\n  level: debug\n"))
	if res.Status != ApplyStatusRejected {
		t.Fatalf("status = %s, want REJECTED", res.Status)
	}
	if res.RejectKind != RejectKindPersist {
		t.Fatalf("reject_kind = %q, want %q", res.RejectKind, RejectKindPersist)
	}
	if rollbackCalls != 1 {
		t.Fatalf("rollback calls = %d, want 1", rollbackCalls)
	}
}

// TestApplier_Idempotent 覆盖「重复下发同一配置不产生副作用」。
func TestApplier_Idempotent(t *testing.T) {
	a, applied, _ := newTestApplier(t)

	newCfg := []byte("log:\n  level: debug\n")
	first := a.Apply(newCfg)
	if first.Status != ApplyStatusApplied {
		t.Fatalf("first status = %s, want APPLIED", first.Status)
	}
	second := a.Apply(newCfg)
	if !second.Unchanged {
		t.Fatalf("second apply must be marked unchanged: %+v", second)
	}
	if second.Version != first.Version {
		t.Fatalf("version changed on identical push: %q -> %q", first.Version, second.Version)
	}
	if len(*applied) != 1 {
		t.Fatalf("hot applier calls = %d, want 1 (second push must be a no-op)", len(*applied))
	}
}

// TestApplier_VersionIgnoresFormatting 覆盖「版本号只看有效配置」。
func TestApplier_VersionIgnoresFormatting(t *testing.T) {
	a, applied, _ := newTestApplier(t)

	first := a.Apply([]byte("log:\n  level: debug\n"))
	// 同样的有效配置，只差注释与空行：版本不该变。
	second := a.Apply([]byte("# 由控制面下发\nlog:\n\n  level: debug\n"))
	if second.Version != first.Version {
		t.Fatalf("version changed on formatting-only diff: %q -> %q", first.Version, second.Version)
	}
	if !second.Unchanged {
		t.Fatalf("formatting-only diff must be reported as unchanged: %+v", second)
	}
	if len(*applied) != 1 {
		t.Fatalf("hot applier calls = %d, want 1", len(*applied))
	}
}

// TestChangedFields 覆盖字段级差异的路径口径。
func TestChangedFields(t *testing.T) {
	oldCfg, err := Parse([]byte("log:\n  level: info\ncgroup:\n  cpu_percent: 50\n"))
	if err != nil {
		t.Fatalf("parse old: %v", err)
	}
	newCfg, err := Parse([]byte("log:\n  level: debug\ncgroup:\n  cpu_percent: 80\ntaskrunner:\n  workdir_ttl_sec: 3600\n"))
	if err != nil {
		t.Fatalf("parse new: %v", err)
	}
	got := ChangedFields(oldCfg, newCfg)
	want := map[string]bool{
		"log.level":                  true,
		"cgroup.cpu_percent":         true,
		"taskrunner.workdir_ttl_sec": true,
	}
	if len(got) != len(want) {
		t.Fatalf("changed fields = %v, want %d entries", got, len(want))
	}
	for _, f := range got {
		if !want[f] {
			t.Fatalf("unexpected changed field %q (all=%v)", f, got)
		}
	}
}

// TestRuntime_HeartbeatInterval 覆盖运行时热值的读写。
func TestRuntime_HeartbeatInterval(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeartbeatInterval = 30
	r := NewRuntime(cfg)
	if r.HeartbeatInterval() != 30*time.Second {
		t.Fatalf("interval = %v, want 30s", r.HeartbeatInterval())
	}
	r.SetHeartbeatIntervalSec(5)
	if r.HeartbeatInterval() != 5*time.Second {
		t.Fatalf("interval = %v, want 5s", r.HeartbeatInterval())
	}
}

// errTest 是热生效失败时返回的哨兵错误。
var errTest = errors.New("hot apply failed")
