package bridge

import (
	"errors"
	"testing"
	"time"
)

func TestSeriesRegistryConflict(t *testing.T) {
	reg := NewSeriesRegistry()
	labels := map[string]string{"device": "sda"}

	// a 先注册：成功
	if err := reg.Claim("a", "disk_bytes", labels); err != nil {
		t.Fatalf("Claim a: %v", err)
	}
	// b 同名+同标签 → 冲突拒绝
	err := reg.Claim("b", "disk_bytes", labels)
	if err == nil {
		t.Fatalf("Claim b same signature = nil, want conflict")
	}
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Owner != "a" || ce.Challenger != "b" {
		t.Errorf("conflict error wrong: %v", err)
	}
	// 同名不同标签集：允许共存（D3：保留原名，只有真冲突才拒绝）
	if err := reg.Claim("b", "disk_bytes", map[string]string{"device": "sdb"}); err != nil {
		t.Errorf("Claim b different labels should pass: %v", err)
	}
	// 同一 exporter 重复注册：幂等
	if err := reg.Claim("a", "disk_bytes", labels); err != nil {
		t.Errorf("Claim a idempotent should pass: %v", err)
	}
	// owner 释放后 b 可接管
	reg.Release("a")
	if err := reg.Claim("b", "disk_bytes", labels); err != nil {
		t.Errorf("Claim b after release should pass: %v", err)
	}
	// 无标签序列的签名 = 名字本身
	if err := reg.Claim("c", "up", nil); err != nil {
		t.Errorf("Claim c no labels: %v", err)
	}
	if err := reg.Claim("d", "up", map[string]string{}); err == nil {
		t.Errorf("Claim d empty labels should conflict with c")
	}
}

func TestSeriesSignatureStable(t *testing.T) {
	a := SeriesSignature("m", map[string]string{"x": "1", "y": "2"})
	b := SeriesSignature("m", map[string]string{"y": "2", "x": "1"})
	if a != b {
		t.Errorf("signature must be order-independent: %q vs %q", a, b)
	}
	if SeriesSignature("m", nil) != "m" {
		t.Errorf("no-label signature = name itself")
	}
}

// TestSeriesRegistrySweepIdle（#122）：长期未再认领的签名被淘汰，
// 之后同名签名可被其他 exporter 认领；活跃签名不受影响。
func TestSeriesRegistrySweepIdle(t *testing.T) {
	reg := NewSeriesRegistry()
	if err := reg.Claim("a", "active", nil); err != nil {
		t.Fatalf("Claim active: %v", err)
	}
	if err := reg.Claim("a", "jittered", map[string]string{"path": "/x"}); err != nil {
		t.Fatalf("Claim jittered: %v", err)
	}
	// 时间倒拨：jittered 签名 2 个周期没被认领，active 刚刚认领。
	reg.mu.Lock()
	sig := SeriesSignature("jittered", map[string]string{"path": "/x"})
	old := reg.lastSeen[sig]
	reg.lastSeen[sig] = old.Add(-2 * time.Minute)
	reg.mu.Unlock()

	if removed := reg.SweepIdle(time.Minute); removed != 1 {
		t.Fatalf("SweepIdle removed = %d, want 1", removed)
	}
	// active 仍在：同 owner 幂等命中。
	if err := reg.Claim("a", "active", nil); err != nil {
		t.Fatalf("active claimed: %v", err)
	}
	// jittered 已出表：b 可接管。
	if err := reg.Claim("b", "jittered", map[string]string{"path": "/x"}); err != nil {
		t.Fatalf("jittered should be reclaimable after sweep: %v", err)
	}
	// idle<=0：不淘汰（防御）。
	if n := reg.SweepIdle(0); n != 0 {
		t.Fatalf("SweepIdle(0) = %d, want 0", n)
	}
}
