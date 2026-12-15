package kernel

import (
	"errors"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

func newTimexTaskAt(read func() (TimexState, error)) *TimexTask {
	cfg := &config.AppConfig{}
	cfg.Timex.Enabled = true
	cfg.Timex.Interval = 10
	task := NewTimexTask(cfg)
	task.Read = read
	return task
}

// TestTimexCollectFullSet 全字段换算：STA_NANO 未置位（µs 口径）。
func TestTimexCollectFullSet(t *testing.T) {
	task := newTimexTaskAt(func() (TimexState, error) {
		return TimexState{
			Offset:   -12345,     // µs
			Freq:     65536 * 10, // +10 ppm（定点）
			Maxerror: 250000,     // µs = 0.25s
			Esterror: 5000,       // µs
			Status:   0x0001,     // STA_PLL，无 STA_UNSYNC → 已同步
			Tick:     10000,      // µs
			Jitter:   25,         // µs
		}, nil
	})
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	want := map[string]float64{
		"kernel_monitor.timex.offset_seconds":   -0.012345,
		"kernel_monitor.timex.frequency_ppm":    10,
		"kernel_monitor.timex.maxerror_seconds": 0.25,
		"kernel_monitor.timex.esterror_seconds": 0.005,
		"kernel_monitor.timex.sync_status":      1,
		"kernel_monitor.timex.tick_seconds":     0.01,
		"kernel_monitor.timex.jitter_seconds":   0.000025,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d metrics, want %d", len(got), len(want))
	}
	for _, m := range got {
		wantVal, ok := want[m.Name]
		if !ok {
			t.Fatalf("unexpected metric %s", m.Name)
		}
		if m.NumValue == nil || *m.NumValue != wantVal {
			t.Fatalf("%s = %v, want %v", m.Name, m.NumValue, wantVal)
		}
		if len(m.Tags) != 0 {
			t.Fatalf("%s must be host-level without tags, got %v", m.Name, m.Tags)
		}
	}
}

// TestTimexNanoPrecision STA_NANO 置位：offset/jitter 按纳秒口径换算。
func TestTimexNanoPrecision(t *testing.T) {
	task := newTimexTaskAt(func() (TimexState, error) {
		return TimexState{Offset: 500, Jitter: 2000, Status: staNano}, nil
	})
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byName := map[string]float64{}
	for _, m := range got {
		if m.NumValue != nil {
			byName[m.Name] = *m.NumValue
		}
	}
	if got := byName["kernel_monitor.timex.offset_seconds"]; got != 5e-7 {
		t.Errorf("offset_seconds = %v, want 5e-7 (ns via STA_NANO)", got)
	}
	if got := byName["kernel_monitor.timex.jitter_seconds"]; got != 2e-6 {
		t.Errorf("jitter_seconds = %v, want 2e-6 (ns via STA_NANO)", got)
	}
}

// TestTimexUnsyncStatus STA_UNSYNC 置位 → sync_status=0（偏移为 0 也不等于
// 已同步——sync 判定只看状态位）。
func TestTimexUnsyncStatus(t *testing.T) {
	task := newTimexTaskAt(func() (TimexState, error) {
		return TimexState{Status: staUnsync}, nil // 未同步，offset=0
	})
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		if m.Name == "kernel_monitor.timex.sync_status" {
			if m.NumValue == nil || *m.NumValue != 0 {
				t.Fatalf("STA_UNSYNC must yield sync_status=0, got %v", m.NumValue)
			}
		}
	}
}

// TestTimexUnsupported 错误（缺权限/内核不支持）→ 结构化 unsupported，
// 不产出任何序列。
func TestTimexUnsupported(t *testing.T) {
	task := newTimexTaskAt(func() (TimexState, error) {
		return TimexState{}, errors.New("operation not permitted")
	})
	got, err := task.DoCollect(time.Now())
	if err == nil {
		t.Fatalf("expected unsupported error")
	}
	if got != nil {
		t.Fatalf("error path must yield no metrics, got %v", got)
	}
	if want := "timex unsupported: operation not permitted"; err.Error() != want {
		t.Fatalf("err = %q, want %q", err.Error(), want)
	}
}
