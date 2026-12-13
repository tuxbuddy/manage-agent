package selfupdate

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.3.0", "0.2.9", 1},
		{"0.2.9", "0.3.0", -1},
		{"0.10.0", "0.9.0", 1},
		{"0.3.0-alpha", "0.3.0", -1},
		{"0.3.0", "0.3.0-alpha", 1},
		{"v0.3.0", "0.3.0", 0},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0", "1.0", 0},
		{"1.0", "1.0.0", 0},
		{"", "0.0.0", 0},
		{"dev", "0.0.1", -1},
		{"1.0.0+build7", "1.0.0", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIsPrerelease(t *testing.T) {
	if !IsPrerelease("1.0.0-alpha") {
		t.Fatal("1.0.0-alpha should be prerelease")
	}
	if IsPrerelease("1.0.0") {
		t.Fatal("1.0.0 should not be prerelease")
	}
}
