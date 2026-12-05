package hardware

import (
	"testing"
)

func TestGenMetric(t *testing.T) {
	cases := []struct {
		name string
		key  string
		line string
		want string
	}{
		{"simple", "arch", "Architecture: x86_64", "x86_64"},
		{"trailing spaces", "cpus", "CPU(s): 8   ", "8"},
		{"value contains colon", "model", "Model name: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := genMetric(c.key, c.line)
			if m == nil {
				t.Fatalf("nil metric")
			}
			if m.Name != c.key {
				t.Errorf("Name = %q, want %q", m.Name, c.key)
			}
			if m.StrValue == nil {
				t.Fatalf("StrValue is nil")
			}
			if *m.StrValue != c.want {
				t.Errorf("StrValue = %q, want %q", *m.StrValue, c.want)
			}
		})
	}
}
