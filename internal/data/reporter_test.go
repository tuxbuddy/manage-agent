// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"testing"
	"time"
)

func TestFragmentSizeConstant(t *testing.T) {
	if fragmentSize != 64*1024 {
		t.Errorf("fragmentSize = %d, want %d", fragmentSize, 64*1024)
	}
}

func TestFragmentCalculation(t *testing.T) {
	tests := []struct {
		size      int
		wantFrags int
	}{
		{0, 0},
		{1, 1},
		{fragmentSize, 1},
		{fragmentSize + 1, 2},
		{fragmentSize * 3, 3},
		{fragmentSize*3 + 100, 4},
	}

	for _, tt := range tests {
		data := make([]byte, tt.size)
		total := len(data) / fragmentSize
		if len(data)%fragmentSize != 0 {
			total++
		}
		if total != tt.wantFrags {
			t.Errorf("size=%d: fragments=%d, want %d", tt.size, total, tt.wantFrags)
		}
	}
}

func TestReporterStopWaitsAndIsIdempotent(t *testing.T) {
	r := NewReporter(nil, 1, nil)
	r.Start()

	done := make(chan struct{})
	go func() {
		r.Stop()
		r.Stop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Reporter.Stop did not return after stopping background loops")
	}
}
