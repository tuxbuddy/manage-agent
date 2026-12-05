// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package connector

import (
	"testing"
	"time"
)

func TestApplyJitter(t *testing.T) {
	base := 10 * time.Second
	jitter := 0.2

	// 多跑几次以验证整个区间。
	for i := 0; i < 100; i++ {
		result := applyJitter(base, jitter)
		min := 8 * time.Second  // 10s - 20%
		max := 12 * time.Second // 10s + 20%
		if result < min || result > max {
			t.Errorf("applyJitter(%v, %v) = %v, want in [%v, %v]", base, jitter, result, min, max)
		}
	}
}

func TestApplyJitterZero(t *testing.T) {
	result := applyJitter(5*time.Second, 0)
	if result != 5*time.Second {
		t.Errorf("applyJitter with 0 jitter = %v, want %v", result, 5*time.Second)
	}
}
