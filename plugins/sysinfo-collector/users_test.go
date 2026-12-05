package main

import "testing"

// fakeRunner 构造一个按命令名返回预设结果的 run 函数，并记录调用顺序。
type fakeRunner struct {
	results map[string]bool
	calls   []string
}

func (f *fakeRunner) run(cmd string, _ ...string) (bool, string) {
	f.calls = append(f.calls, cmd)
	if f.results[cmd] {
		return true, "output of " + cmd
	}
	return false, "exec: not found"
}

func TestLastLoginReport_FallbackOrder(t *testing.T) {
	cases := []struct {
		name  string
		ok    map[string]bool
		want  bool
		out   string
		calls []string
	}{
		// Debian 12 / Ubuntu 24.04：lastlog 可用，不再尝试 lastlog2
		{"lastlog available", map[string]bool{"lastlog": true}, true, "output of lastlog", []string{"lastlog"}},
		// Debian 13 / Ubuntu 26.04：lastlog 已移除，回退到 lastlog2
		{"lastlog2 fallback", map[string]bool{"lastlog2": true}, true, "output of lastlog2", []string{"lastlog", "lastlog2"}},
		// 全新系统上 lastlog2 因没有登录数据库而失败，此时返回 false
		{"neither works", map[string]bool{}, false, "", []string{"lastlog", "lastlog2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			runner := &fakeRunner{results: c.ok}
			gotOK, gotOut := lastLoginReport(runner.run)
			if gotOK != c.want || gotOut != c.out {
				t.Errorf("lastLoginReport = (%v, %q), want (%v, %q)", gotOK, gotOut, c.want, c.out)
			}
			if len(runner.calls) != len(c.calls) {
				t.Fatalf("calls = %v, want %v", runner.calls, c.calls)
			}
			for i := range runner.calls {
				if runner.calls[i] != c.calls[i] {
					t.Errorf("calls[%d] = %q, want %q", i, runner.calls[i], c.calls[i])
				}
			}
		})
	}
}
