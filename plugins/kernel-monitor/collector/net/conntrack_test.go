package net

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

func TestConntrackCollect(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nf_conntrack_count"), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nf_conntrack_max"), []byte("65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := NewConntrackTask(&config.AppConfig{})
	task.SysctlDir = dir
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d metrics, want 2", len(got))
	}
	byName := map[string]float64{}
	for _, m := range got {
		byName[m.Name] = *m.NumValue
	}
	if byName["kernel_monitor.conntrack.entry_count"] != 42 ||
		byName["kernel_monitor.conntrack.entry_max"] != 65536 {
		t.Fatalf("values wrong: %+v", byName)
	}
}

// TestConntrackUnsupported：count 或 max 缺失/非法 → 结构化 unsupported
// 错误（进自观测），不伪造 0。
func TestConntrackUnsupported(t *testing.T) {
	cases := []struct {
		name    string
		count   *string
		max     *string
		wantErr string
	}{
		{"dir missing", nil, nil, "unsupported"},
		{"count missing", nil, ptr("10\n"), "unsupported"},
		{"max missing", ptr("10\n"), nil, "unsupported"},
		{"count invalid", ptr("abc\n"), ptr("10\n"), "invalid count"},
		{"max invalid", ptr("10\n"), ptr("not-a-number\n"), "invalid max"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.count != nil {
				if err := os.WriteFile(filepath.Join(dir, "nf_conntrack_count"), []byte(*tc.count), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.max != nil {
				if err := os.WriteFile(filepath.Join(dir, "nf_conntrack_max"), []byte(*tc.max), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			task := NewConntrackTask(&config.AppConfig{})
			task.SysctlDir = dir
			if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want contains %q", err, tc.wantErr)
			}
		})
	}
}

func ptr(s string) *string { return &s }
