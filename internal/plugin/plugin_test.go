package plugin

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"
)

// newTestLogger 返回一个 nop logger，避免测试输出干扰。
func newTestLogger() logx.Logger {
	return logx.Nop()
}

func TestIsFileExist(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	if !isFileExist(file) {
		t.Errorf("existing file should be reported as existing")
	}
	if !isFileExist(dir) {
		t.Errorf("directory should be reported as existing")
	}
	if isFileExist(filepath.Join(dir, "no-such")) {
		t.Errorf("missing path should not be reported as existing")
	}
}

func TestPlugin_ResolvedArgs(t *testing.T) {
	cases := []struct {
		name string
		args string
		want []string
	}{
		{"empty", "", nil},
		{"single", "--flag", []string{"--flag"}},
		{"multi space", "-a 1 -b   2", []string{"-a", "1", "-b", "2"}},
		{"tabs", "-x\t1\t-y 2", []string{"-x", "1", "-y", "2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Plugin{Args: c.args}
			got := p.ResolvedArgs()
			if len(got) != len(c.want) {
				t.Fatalf("len = %d, want %d (got=%v)", len(got), len(c.want), got)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("idx %d = %q, want %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestPlugin_EvaluateCronExpr(t *testing.T) {
	log := newTestLogger()

	t.Run("no random part", func(t *testing.T) {
		p := &Plugin{Cron: "*/5 * * * * *", log: log}
		got, err := p.EvaluateCronExpr()
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if got != "*/5 * * * * *" {
			t.Errorf("got %q, want unchanged", got)
		}
	})

	t.Run("R(min-max) replaced with int in range", func(t *testing.T) {
		p := &Plugin{Cron: "R(0-59) R(1-3) * * * *", log: log}
		got, err := p.EvaluateCronExpr()
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		fields := strings.Fields(got)
		if len(fields) != 6 {
			t.Fatalf("fields = %v", fields)
		}
		// 第 1 个字段应在 [0, 59]，第 2 个字段应在 [1, 3]
		f0, err := strconv.Atoi(fields[0])
		if err != nil {
			t.Fatalf("first field not int: %q", fields[0])
		}
		if f0 < 0 || f0 > 59 {
			t.Errorf("field0 = %d, out of [0,59]", f0)
		}
		f1, err := strconv.Atoi(fields[1])
		if err != nil {
			t.Fatalf("second field not int: %q", fields[1])
		}
		if f1 < 1 || f1 > 3 {
			t.Errorf("field1 = %d, out of [1,3]", f1)
		}
	})

	t.Run("R with min>max keeps original", func(t *testing.T) {
		p := &Plugin{Cron: "R(10-5) * * * * *", log: log}
		got, err := p.EvaluateCronExpr()
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if !strings.HasPrefix(got, "R(10-5)") {
			t.Errorf("invalid range should be left untouched, got %q", got)
		}
	})
}

func TestNormalizeCronSpec(t *testing.T) {
	tests := []struct {
		name     string
		spec     string
		want     string
		wantJit  time.Duration
		wantDegr bool
		wantErr  bool
	}{
		{
			name: "5-field passthrough",
			spec: "*/6 * * * *",
			want: "*/6 * * * *",
		},
		{
			name: "5-field quartz dow mark",
			spec: "30 4 * * ?",
			want: "30 4 * * *",
		},
		{
			name:    "6-field constant second becomes jitter",
			spec:    "23 41 14 * * ?",
			want:    "41 14 * * *",
			wantJit: 23 * time.Second,
		},
		{
			// 秒级周期剥掉秒位后即分钟粒度：*/30 秒 → 每分钟整点，频率只降不升。
			name:     "6-field step second degrades",
			spec:     "*/30 * * * * *",
			want:     "* * * * *",
			wantDegr: true,
		},
		{
			name:    "6-field plain (robfig 5+0) becomes zero jitter",
			spec:    "0 30 4 * * *",
			want:    "30 4 * * *",
			wantJit: 0,
		},
		{
			name: "@every passthrough",
			spec: "@every 90s",
			want: "@every 90s",
		},
		{
			name:    "too few fields",
			spec:    "* * *",
			wantErr: true,
		},
		{
			name:    "too many fields",
			spec:    "0 30 4 * * * 2026",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, jit, degraded, err := NormalizeCronSpec(tt.spec)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got normalized %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("normalized = %q, want %q", got, tt.want)
			}
			if jit != tt.wantJit {
				t.Errorf("jitter = %v, want %v", jit, tt.wantJit)
			}
			if degraded != tt.wantDegr {
				t.Errorf("degraded = %v, want %v", degraded, tt.wantDegr)
			}
		})
	}
}

func TestPlugin_Validate(t *testing.T) {
	log := newTestLogger()

	dir := t.TempDir()
	exec := filepath.Join(dir, "fake_exec.sh")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}

	tests := []struct {
		name      string
		p         *Plugin
		wantErr   bool
		errSubstr string
	}{
		{
			name:      "missing name",
			p:         &Plugin{log: log},
			wantErr:   true,
			errSubstr: "name is required",
		},
		{
			name:      "missing exec_path",
			p:         &Plugin{Name: "demo", log: log},
			wantErr:   true,
			errSubstr: "exec_path is required",
		},
		{
			name:      "exec_path not exist",
			p:         &Plugin{Name: "demo", ExecPath: filepath.Join(dir, "no-such"), log: log},
			wantErr:   true,
			errSubstr: "does not exist",
		},
		{
			name:      "missing cron",
			p:         &Plugin{Name: "demo", ExecPath: exec, log: log},
			wantErr:   true,
			errSubstr: "cron is required",
		},
		{
			name:    "valid plugin",
			p:       &Plugin{Name: "demo", ExecPath: exec, Cron: "*/5 * * * *", log: log},
			wantErr: false,
		},
		{
			// 旧 6 段带随机秒的存量写法：秒位折算为抖动，5 段收敛，加载不报错。
			name:    "legacy six-field with random seconds",
			p:       &Plugin{Name: "demo", ExecPath: exec, Cron: "R(0-59) R(0-59) R(0-23) * * ?", log: log},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.p.Validate()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.errSubstr)
				}
				if !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("error = %v, want substring %q", err, tt.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestPlugin_Validate_TimeoutClamp(t *testing.T) {
	log := newTestLogger()
	dir := t.TempDir()
	exec := filepath.Join(dir, "fake_exec.sh")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}

	p := &Plugin{
		Name:     "demo",
		ExecPath: exec,
		Cron:     "*/5 * * * * *",
		Timeout:  99999,
		log:      log,
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate err: %v", err)
	}
	if p.Timeout != 7200 {
		t.Errorf("Timeout = %d, want clamped to 7200", p.Timeout)
	}
}
