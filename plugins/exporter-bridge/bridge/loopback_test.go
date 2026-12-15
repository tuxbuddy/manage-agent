package bridge

import (
	"errors"
	"strings"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.8.8.8", true},
		{"localhost", true},
		{"LOCALHOST", true},
		{"::1", true},
		{"[::1]", true},
		{"0.0.0.0", false},
		{"192.168.1.5", false},
		{"10.0.0.5", false},
		{"", false},
		{"example.com", false},
		{"ip6-localhost", false}, // 黑名单式校验不解析 DNS，本名之外一律拒绝
	}
	for _, c := range cases {
		if got := isLoopbackHost(c.host); got != c.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestValidateLoopbackURL(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:9100",
		"http://127.0.0.1:9100/metrics/",
		"http://localhost:9115",
		"http://[::1]:9256",
		"https://127.0.0.1:443",
	} {
		if _, err := ValidateLoopbackURL(raw); err != nil {
			t.Errorf("ValidateLoopbackURL(%q) unexpected error: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://10.0.0.5:9100/metrics",
		"http://example.com/metrics",
		"http://0.0.0.0:9100/metrics",
		"http://:9100/metrics",
		"ftp://127.0.0.1:9100",
		"127.0.0.1:9100",
	} {
		_, err := ValidateLoopbackURL(raw)
		if err == nil {
			t.Errorf("ValidateLoopbackURL(%q) = nil, want error", raw)
			continue
		}
		if strings.Contains(raw, "10.0.0.5") || strings.Contains(raw, "example.com") ||
			strings.Contains(raw, "0.0.0.0") {
			var le *LoopbackError
			if !errors.As(err, &le) {
				t.Errorf("ValidateLoopbackURL(%q) error %v is not *LoopbackError", raw, err)
			}
		}
	}
}

func TestValidateListenArgs(t *testing.T) {
	ok := [][]string{
		{"--web.listen-address=127.0.0.1:9101"},
		{"-web.listen-address=127.0.0.1:9101"},
		{"--web.listen-address", "127.0.0.1:9101"},
		{"--web.listen-address=localhost:9115"},
		{"--web.listen-address=[::1]:9256"},
		{"--web.listen-address=127.0.0.1"}, // 裸地址无端口：host 回环即可
		{"--config.file=/etc/bb.yml", "-web.listen-address", "localhost:9115", "--log.level=info"},
	}
	for _, args := range ok {
		if err := ValidateListenArgs(args); err != nil {
			t.Errorf("ValidateListenArgs(%v) = %v, want nil", args, err)
		}
	}

	bad := []struct {
		args      []string
		wantLoops bool // true = 应为 NotLoopbackError，false = UnverifiableError
	}{
		{[]string{"--web.listen-address=0.0.0.0:9101"}, true},
		{[]string{"-web.listen-address", "0.0.0.0:9101"}, true},
		{[]string{"--web.listen-address=:9101"}, true}, // 空 host = 全接口
		{[]string{"--web.listen-address=192.168.1.5:9100"}, true},
		{[]string{"--web.listen-address=example.com:9100"}, true},
		{[]string{"--web.listen-address="}, true},      // 空 value
		{[]string{"--config.file=/etc/bb.yml"}, false}, // 无 listen flag → fail-closed
		{[]string{"--log.level=info"}, false},
		{[]string{"--web.listen-address=127.0.0.1:9101", "--web.listen-address=0.0.0.0:9101"}, true}, // 多值一个坏即拒
	}
	for _, c := range bad {
		err := ValidateListenArgs(c.args)
		if err == nil {
			t.Errorf("ValidateListenArgs(%v) = nil, want error", c.args)
			continue
		}
		if c.wantLoops {
			var nle *NotLoopbackError
			if !errors.As(err, &nle) {
				t.Errorf("ValidateListenArgs(%v) error %v is not *NotLoopbackError", c.args, err)
			}
		} else {
			var ue *UnverifiableError
			if !errors.As(err, &ue) {
				t.Errorf("ValidateListenArgs(%v) error %v is not *UnverifiableError", c.args, err)
			}
		}
	}
}

func TestExtractListenPorts(t *testing.T) {
	ports, err := ExtractListenPorts([]string{
		"--web.listen-address=127.0.0.1:9101",
		"--collector.disable-defaults",
		"-web.listen-address", "localhost:9101",
	})
	if err != nil {
		t.Fatalf("ExtractListenPorts unexpected error: %v", err)
	}
	if len(ports) != 2 || ports[0] != 9101 || ports[1] != 9101 {
		t.Errorf("ExtractListenPorts = %v, want [9101 9101]", ports)
	}
	if _, err := ExtractListenPorts([]string{"--web.listen-address=127.0.0.1:notaport"}); err == nil {
		t.Errorf("ExtractListenPorts(bad port) = nil error, want error")
	}
}
