package reconcile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// cfgA / cfgB 是两份等价合法、版本不同的最小配置。
const (
	cfgA = `gateway_addrs:
  - "127.0.0.1:9443"
heartbeat_interval_sec: 30
`
	cfgB = `gateway_addrs:
  - "127.0.0.1:9443"
heartbeat_interval_sec: 45
`
)

// newFixture 构造一个对账器测试环境：磁盘配置 A + 基于它的 Applier + 意图日志。
func newFixture(t *testing.T) (string, *config.Applier, *Journal, *Reconciler) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(cfgA), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Parse([]byte(cfgA))
	if err != nil {
		t.Fatalf("parse config A: %v", err)
	}
	applier := config.NewApplier(path, cfg)
	journal := NewJournal(filepath.Join(dir, "reconcile"), logx.Nop())
	rc := NewReconciler(applier, path, journal, 0, logx.Nop())
	return path, applier, journal, rc
}

func versionOf(t *testing.T, raw string) string {
	t.Helper()
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("parse fixture config: %v", err)
	}
	return config.CanonicalVersion(cfg)
}

// desiredAdopted 报告 apply 结果是否表示「期望已被节点采纳」：
// APPLIED 与 PENDING_RESTART 都算（后者是已生效到最大程度，剩余字段
// 重启后自然齐平，与 journal.MarkResult 的口径一致）。
func desiredAdopted(res *config.ApplyResult) bool {
	return res.Status == config.ApplyStatusApplied || res.Status == config.ApplyStatusPendingRestart
}

// TestReconcileOnce_RestoresTamperedDisk 验收 #28「节点配置被本地篡改后，
// 能在下一次对账周期内自动收敛」：磁盘内容被改坏 / 改成别的合法配置，
// 对账都会从内存生效态恢复磁盘。
func TestReconcileOnce_RestoresTamperedDisk(t *testing.T) {
	cases := map[string]string{
		"garbage bytes":   `not: [valid`,
		"other valid cfg": cfgB,
	}
	for name, tampered := range cases {
		t.Run(name, func(t *testing.T) {
			path, applier, _, rc := newFixture(t)
			if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
				t.Fatalf("tamper: %v", err)
			}

			res := rc.ReconcileOnce("periodic")
			if !res.DriftRestored {
				t.Fatalf("expected drift restore, got %+v (err=%s)", res, res.DriftError)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read restored config: %v", err)
			}
			if got := versionOf(t, string(raw)); got != applier.Version() {
				t.Errorf("restored disk version = %s, want applied %s", got, applier.Version())
			}
			// 幂等：恢复后下一轮不再动作。
			if res2 := rc.ReconcileOnce("periodic"); res2.DriftRestored {
				t.Error("second reconcile should be a no-op after restore")
			}
		})
	}
}

// TestReconcileOnce_MissingDiskFileRestored 磁盘文件丢失同样按漂移恢复。
func TestReconcileOnce_MissingDiskFileRestored(t *testing.T) {
	path, applier, _, rc := newFixture(t)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	res := rc.ReconcileOnce("periodic")
	if !res.DriftRestored {
		t.Fatalf("expected restore of missing file, got %+v", res)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("restored file should exist: %v", err)
	}
	if got := versionOf(t, string(raw)); got != applier.Version() {
		t.Errorf("restored version = %s, want %s", got, applier.Version())
	}
}

// TestReconcileOnce_BackfillsPendingDesired 验收 #28「断线期间的配置变更在
// 恢复后补齐」：意图日志里有未生效期望 → 对账重放 apply；重放幂等。
func TestReconcileOnce_BackfillsPendingDesired(t *testing.T) {
	path, applier, journal, rc := newFixture(t)
	journal.RecordDesired([]byte(cfgB))

	res := rc.ReconcileOnce("reconnect")
	// cfgB 只改了未登记热生效的字段 → PENDING_RESTART（已生效到最大程度，
	// 与 APPLIED 同样视为「期望已采纳」，见 journal.MarkResult 的口径）。
	if res.Applied == nil || !desiredAdopted(res.Applied) {
		t.Fatalf("expected backfill apply, got %+v", res)
	}
	if applier.Version() != versionOf(t, cfgB) {
		t.Errorf("applied version = %s, want cfgB", applier.Version())
	}
	// Apply 已把期望持久化到磁盘。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if got := versionOf(t, string(raw)); got != versionOf(t, cfgB) {
		t.Errorf("disk version = %s, want cfgB", got)
	}
	// 意图日志已结清。
	if pending, err := journal.Pending(); err != nil || pending != nil {
		t.Errorf("pending should be cleared, got %+v (err=%v)", pending, err)
	}
	// 幂等：重复对账不产生重复副作用。
	if res2 := rc.ReconcileOnce("periodic"); res2.Applied != nil {
		t.Errorf("second reconcile should not re-apply, got %+v", res2.Applied)
	}
}

// TestReconcileOnce_AlreadyAppliedMarksReconciled 任务补偿决策：期望版本与
// 实际生效一致时「标记 reconciled」，不重放、不要求控制面 re-dispatch。
func TestReconcileOnce_AlreadyAppliedMarksReconciled(t *testing.T) {
	_, applier, journal, rc := newFixture(t)
	journal.RecordDesired([]byte(cfgA)) // 与当前生效一致

	res := rc.ReconcileOnce("periodic")
	if res.Applied != nil {
		t.Fatalf("consistent desired must not re-apply, got %+v", res.Applied)
	}
	if pending, err := journal.Pending(); err != nil || pending != nil {
		t.Errorf("record should be marked reconciled, got %+v (err=%v)", pending, err)
	}
	if applier.Version() != versionOf(t, cfgA) {
		t.Errorf("applied version changed unexpectedly: %s", applier.Version())
	}
}

// TestReconcileOnce_UnparsableDesiredWaitsForFix parse 类拒绝是永久错误：
// 不做无谓重试，等控制面修复（新版本覆盖记录）后立即生效。
func TestReconcileOnce_UnparsableDesiredWaitsForFix(t *testing.T) {
	_, applier, journal, rc := newFixture(t)
	journal.RecordDesired([]byte(`not: [valid`))

	res := rc.ReconcileOnce("periodic")
	if res.Applied != nil {
		t.Fatalf("unparsable desired must not be applied, got %+v", res.Applied)
	}
	if res.Skipped == "" || !strings.Contains(res.Skipped, "unparsable") {
		t.Errorf("expected unparsable skip reason, got %+v", res)
	}

	// 控制面修复后（新期望）→ 立即生效。
	journal.RecordDesired([]byte(cfgB))
	res2 := rc.ReconcileOnce("periodic")
	if res2.Applied == nil || !desiredAdopted(res2.Applied) {
		t.Fatalf("fixed desired should apply, got %+v", res2)
	}
	if applier.Version() != versionOf(t, cfgB) {
		t.Errorf("applied version = %s, want cfgB", applier.Version())
	}
}

// TestBackoff_ApplyRejectedRetriesWithBackoff 验收「被拒后自动重试 + 退避」：
// 热字段应用失败 → REJECTED；退避窗口内不重试；窗口过后重试；控制面修复
// 期望（版本变化）后立即重试成功。
func TestBackoff_ApplyRejectedRetriesWithBackoff(t *testing.T) {
	_, applier, journal, rc := newFixture(t)
	// 让 heartbeat_interval_sec 的热生效必然失败（apply 类拒绝，可重试）。
	applier.RegisterHot("heartbeat_interval_sec", func(newCfg, oldCfg *config.Config) error {
		return context.DeadlineExceeded
	})
	journal.RecordDesired([]byte(cfgB))

	res := rc.ReconcileOnce("periodic")
	if res.Applied == nil || res.Applied.Status != config.ApplyStatusRejected {
		t.Fatalf("expected rejection, got %+v", res)
	}
	if res.Applied.RejectKind != config.RejectKindApply {
		t.Errorf("reject kind = %s, want apply", res.Applied.RejectKind)
	}

	// 退避窗口内：不重试。
	res2 := rc.ReconcileOnce("periodic")
	if res2.Applied != nil {
		t.Fatalf("must not retry inside backoff window, got %+v", res2.Applied)
	}
	if !strings.Contains(res2.Skipped, "backoff") {
		t.Errorf("expected backoff skip, got %+v", res2)
	}

	// 伪造退避窗口已过（不真实睡眠）：重试仍被拒（期望没变），继续退避。
	rc.mu.Lock()
	rc.rejectedAt = time.Now().Add(-30 * time.Second) // attempt=1 → 窗口 20s，已过
	rc.mu.Unlock()
	res3 := rc.ReconcileOnce("periodic")
	if res3.Applied == nil || res3.Applied.Status != config.ApplyStatusRejected {
		t.Fatalf("expected retry after backoff window, got %+v", res3)
	}

	// 控制面修复期望（版本变化）：不受退避约束，立即重试成功。
	journal.RecordDesired([]byte(strings.Replace(cfgB, "heartbeat_interval_sec: 45", "heartbeat_interval_sec: 50", 1)))
	rc.ResetBackoff("") // 新期望下发路径（CMD_CONFIG_PUSH 成功/记录覆盖）会清退避
	res4 := rc.ReconcileOnce("periodic")
	if res4.Applied == nil || res4.Applied.Status != config.ApplyStatusRejected {
		t.Fatalf("fixed desired should apply, got %+v", res4)
	}
	if applier.Version() == versionOf(t, cfgB) {
		t.Error("applier should not have adopted cfgB (rejected hot field)")
	}
}

// TestBackoffResetsWhenDesiredVersionChanges 版本变化自动重置退避（
// rejected-then-fixed 语义），不需要外部 ResetBackoff 调用。
func TestBackoffResetsWhenDesiredVersionChanges(t *testing.T) {
	_, applier, journal, rc := newFixture(t)
	applier.RegisterHot("heartbeat_interval_sec", func(*config.Config, *config.Config) error {
		return context.DeadlineExceeded
	})
	journal.RecordDesired([]byte(cfgB))
	if res := rc.ReconcileOnce("periodic"); res.Applied == nil || res.Applied.Status != config.ApplyStatusRejected {
		t.Fatalf("expected rejection, got %+v", res)
	}

	// 控制面修复：新期望（不同版本）直接重试，不被上一版本的退避窗口挡住。
	journal.RecordDesired([]byte(strings.Replace(cfgA, "heartbeat_interval_sec: 30", "heartbeat_interval_sec: 99", 1)))
	rc2 := rc // 同一对账器
	res := rc2.ReconcileOnce("periodic")
	if res.Skipped != "" {
		t.Fatalf("version change must bypass backoff, got skip %q", res.Skipped)
	}
}

// TestHookFiresOnConvergence 收敛补偿钩子：对账路径成功 apply 后回调。
func TestHookFiresOnConvergence(t *testing.T) {
	_, applier, journal, rc := newFixture(t)
	fired := make(chan string, 4)
	rc.RegisterHook(func(res config.ApplyResult, cause string) {
		fired <- cause + ":" + string(res.Status)
	})
	journal.RecordDesired([]byte(cfgB))
	var applied *config.ApplyResult
	result := rc.ReconcileOnce("reconnect")
	if result.Applied == nil || !desiredAdopted(result.Applied) {
		t.Fatalf("expected apply, got %+v", result)
	}
	applied = result.Applied
	select {
	case got := <-fired:
		if got != "reconnect:"+string(applied.Status) {
			t.Errorf("hook got %q, want reconnect:%s", got, applied.Status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hook did not fire")
	}
	if applier.Version() != versionOf(t, cfgB) {
		t.Errorf("applied version = %s, want cfgB", applier.Version())
	}
}

// TestJournal_PersistenceAcrossRestart 意图日志跨进程存活：新 Journal 实例
// 能读到 pending 期望（进程重启后的 backfill 依据）。
func TestJournal_PersistenceAcrossRestart(t *testing.T) {
	_, _, journal, _ := newFixture(t)
	journal.RecordDesired([]byte(cfgB))

	reopened := NewJournal(strings.TrimSuffix(strings.TrimSuffix(journal.path(), "/desired.json"), ""), logx.Nop())
	reopened = NewJournal(filepath.Dir(journal.path()), logx.Nop())
	pending, err := reopened.Pending()
	if err != nil || pending == nil {
		t.Fatalf("pending after reopen = %+v (err=%v)", pending, err)
	}
	if pending.Version != versionOf(t, cfgB) {
		t.Errorf("pending version = %s, want cfgB", pending.Version)
	}
	if len(pending.Raw) == 0 {
		t.Error("pending raw payload missing")
	}
}

// TestJournal_CorruptedJournalIsSkippedNotFatal 日志损坏（磁盘损坏/半写）
// 不应打断对账：跳过并如实报告。
func TestJournal_CorruptedJournalIsSkippedNotFatal(t *testing.T) {
	_, _, _, rc := newFixture(t)
	if err := os.MkdirAll(filepath.Dir(rc.journal.path()), 0o755); err != nil {
		t.Fatalf("mkdir journal dir: %v", err)
	}
	if err := os.WriteFile(rc.journal.path(), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt journal: %v", err)
	}
	res := rc.ReconcileOnce("periodic")
	if res.Applied != nil {
		t.Fatalf("must not apply on corrupted journal, got %+v", res.Applied)
	}
	if res.Skipped == "" || !strings.Contains(res.Skipped, "journal unreadable") {
		t.Errorf("expected journal-unreadable skip, got %+v", res)
	}
}

// TestRun_NudgeTriggersImmediateReconcile 验收 #28「断线恢复后强制对账」：
// Nudge 唤醒立即对账，不等周期 tick。
func TestRun_NudgeTriggersImmediateReconcile(t *testing.T) {
	path, applier, journal, rc := newFixture(t)
	rc.interval = 30 * time.Second // tick 很慢：只有 nudge 能触发

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		rc.Run(ctx)
		close(done)
	}()

	journal.RecordDesired([]byte(cfgB))
	rc.Nudge("reconnect")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if applier.Version() == versionOf(t, cfgB) {
			cancel()
			<-done
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatalf("nudge did not reconcile within 2s (config at %s)", path)
}

// TestApplier_Materialize 恢复来源契约：Materialize 的字节再解析后的规范
// 版本必须等于 applier.Version()（磁盘漂移恢复的正确性依赖这一点）。
func TestApplier_Materialize(t *testing.T) {
	_, applier, _, _ := newFixture(t)
	raw, err := applier.Materialize()
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if got := versionOf(t, string(raw)); got != applier.Version() {
		t.Errorf("materialized version = %s, want %s", got, applier.Version())
	}
}
