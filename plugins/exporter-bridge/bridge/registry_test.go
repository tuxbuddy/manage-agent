package bridge

import (
	"errors"
	"testing"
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
