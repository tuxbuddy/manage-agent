package bridge

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequirementsEmpty(t *testing.T) {
	ok, _ := (*Requirements)(nil).Satisfied()
	if !ok {
		t.Errorf("nil requirements must pass")
	}
	ok, _ = (&Requirements{}).Satisfied()
	if !ok {
		t.Errorf("empty requirements must pass")
	}
}

func TestRequirementsFile(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "exists")
	if err := os.WriteFile(existing, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	// 任一满足即可（any_of）
	r := &Requirements{AnyOf: []Requirement{
		{Kind: "file", Value: missing},
		{Kind: "file", Value: existing},
	}}
	if ok, detail := r.Satisfied(); !ok {
		t.Errorf("any_of satisfied expected, detail: %s", detail)
	}
	// 全部缺失 → 不满足 + 细节可诊断
	r = &Requirements{AnyOf: []Requirement{{Kind: "file", Value: missing}}}
	ok, detail := r.Satisfied()
	if ok {
		t.Errorf("missing file must not satisfy")
	}
	if !strings.Contains(detail, missing) {
		t.Errorf("detail should mention missing path: %q", detail)
	}
}

func TestRequirementsCommand(t *testing.T) {
	// go 一定在 PATH（测试自身由 go 跑）
	r := &Requirements{AnyOf: []Requirement{{Kind: "command", Value: "go"}}}
	if ok, detail := r.Satisfied(); !ok {
		t.Errorf("command go should satisfy: %s", detail)
	}
	r = &Requirements{AnyOf: []Requirement{{Kind: "command", Value: "no-such-cmd-exporter-bridge-xyz"}}}
	if ok, _ := r.Satisfied(); ok {
		t.Errorf("missing command must not satisfy")
	}
}

func TestRequirementsGlob(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ipmi0"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Requirements{AnyOf: []Requirement{{Kind: "glob", Value: filepath.Join(dir, "ipmi*")}}}
	if ok, detail := r.Satisfied(); !ok {
		t.Errorf("glob should match: %s", detail)
	}
	r = &Requirements{AnyOf: []Requirement{{Kind: "glob", Value: filepath.Join(dir, "rdma*")}}}
	if ok, _ := r.Satisfied(); ok {
		t.Errorf("glob no match must not satisfy")
	}
}

func TestRequirementsUnknownKind(t *testing.T) {
	r := &Requirements{AnyOf: []Requirement{{Kind: "telepathy", Value: "x"}}}
	if ok, detail := r.Satisfied(); ok || detail == "" {
		t.Errorf("unknown kind must fail with detail")
	}
}

// TestRequirementsNvidiaIpmiShape 校验真实实例 yml 语义在「无设备环境」下的
// 判定形态（kind 集合正确）；设备是否真实存在由部署机决定，不做硬断言。
func TestRequirementsNvidiaIpmiShape(t *testing.T) {
	nvidia := &Requirements{AnyOf: []Requirement{
		{Kind: "file", Value: "/proc/driver/nvidia"},
		{Kind: "command", Value: "nvidia-smi"},
	}}
	ok, _ := nvidia.Check(&sysProbe{
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		lookPath: func(string) (string, error) { return "", exec.ErrNotFound },
		glob:     func(string) ([]string, error) { return nil, nil },
	})
	if ok {
		t.Errorf("nvidia requires must fail without device and without nvidia-smi")
	}
	ipmi := &Requirements{AnyOf: []Requirement{{Kind: "glob", Value: "/dev/ipmi*"}}}
	ok, _ = ipmi.Check(&sysProbe{
		stat:     func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		lookPath: func(string) (string, error) { return "", exec.ErrNotFound },
		glob:     func(string) ([]string, error) { return nil, nil },
	})
	if ok {
		t.Errorf("ipmi requires must fail without /dev/ipmi*")
	}
}
