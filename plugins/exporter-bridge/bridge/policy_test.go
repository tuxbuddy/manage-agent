package bridge

import "testing"

func TestNewPolicyBadRegex(t *testing.T) {
	if _, err := NewPolicy([]string{"[bad"}, nil, nil, 10); err == nil {
		t.Errorf("NewPolicy(bad allow regex) = nil error")
	}
	if _, err := NewPolicy(nil, []string{"a("}, nil, 10); err == nil {
		t.Errorf("NewPolicy(bad deny regex) = nil error")
	}
	if _, err := NewPolicy(nil, nil, []string{"*"}, 10); err == nil {
		t.Errorf("NewPolicy(bad label regex) = nil error")
	}
}

func TestPolicyAllowDeny(t *testing.T) {
	p, err := NewPolicy([]string{`^node_`}, []string{`_debug$`}, nil, 0)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	cases := []struct {
		name string
		want bool
	}{
		{"node_cpu_seconds_total", true},
		{"node_load1", true},
		{"node_debug", false}, // deny 优先于 allow
		{"http_requests_total", false},
	}
	for _, c := range cases {
		if got := p.AllowName(c.name); got != c.want {
			t.Errorf("AllowName(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPolicyAllowEmpty(t *testing.T) {
	p, err := NewPolicy(nil, []string{`^go_`}, nil, 0)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	if !p.AllowName("anything") {
		t.Errorf("allow empty must pass everything not denied")
	}
	if p.AllowName("go_gc_duration_seconds") {
		t.Errorf("denied name passed")
	}
}

func TestPolicyLabelDeny(t *testing.T) {
	p, err := NewPolicy(nil, nil, []string{`^(uuid|instance|verbose_.*)$`}, 0)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	labels := map[string]string{"device": "sda", "uuid": "x", "instance": "y", "verbose_note": "z"}
	got := p.FilterLabels(labels)
	if len(got) != 1 || got["device"] != "sda" {
		t.Errorf("FilterLabels = %v, want only device", got)
	}
	// 无 deny 规则时原样返回（不拷贝）
	p2, _ := NewPolicy(nil, nil, nil, 0)
	if got := p2.FilterLabels(labels); len(got) != 4 {
		t.Errorf("FilterLabels(no deny) = %v, want unchanged", got)
	}
	// nil 输入安全
	if got := p.FilterLabels(nil); got != nil {
		t.Errorf("FilterLabels(nil) = %v, want nil", got)
	}
}

func TestTruncator(t *testing.T) {
	tr := NewTruncator(3)
	kept, dropped := 0, 0
	for i := 0; i < 5; i++ {
		if tr.Allow() {
			kept++
		} else {
			dropped++
		}
	}
	if kept != 3 || dropped != 2 || tr.Dropped != 2 {
		t.Errorf("truncator kept=%d dropped=%d (field %d), want 3/2/2", kept, dropped, tr.Dropped)
	}
	unlimited := NewTruncator(0)
	for i := 0; i < 100; i++ {
		if !unlimited.Allow() {
			t.Fatalf("limit<=0 must be unlimited")
		}
	}
}
