package httpreport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestBuildPatchInstallCommand(t *testing.T) {
	pkgs := []patchPackageSpec{{Name: "openssl", Version: "3.0.2-1.oc9"}, {Name: "curl", Version: "8.0.2-1"}}
	cases := []struct{ pm, want string }{
		{"apt", "DEBIAN_FRONTEND=noninteractive apt-get install -y -- openssl=3.0.2-1.oc9 curl=8.0.2-1"},
		{"dnf", "dnf install -y -- openssl-3.0.2-1.oc9 curl-8.0.2-1"},
		{"yum", "yum install -y -- openssl-3.0.2-1.oc9 curl-8.0.2-1"},
	}
	for _, tc := range cases {
		got, err := buildPatchInstallCommand(tc.pm, pkgs)
		if err != nil || got != tc.want {
			t.Fatalf("%s: got %q err=%v want %q", tc.pm, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ pm, name, version string }{
		{"dnf", "curl", "8.0.2"}, {"yum", "curl", "8-"}, {"apt", "abc", ""}, {"apt", "a/b", "1"}, {"apt", "curl", "3*"}, {"apt", "curl", "3 --bad"}, {"dnf", "--flag", "2-1"},
	} {
		if cmd, err := buildPatchInstallCommand(tc.pm, []patchPackageSpec{{Name: tc.name, Version: tc.version}}); err == nil {
			t.Fatalf("unsafe pin accepted: %q", cmd)
		}
	}
	if _, err := buildPatchInstallCommand("apt", append(pkgs, pkgs[0])); err == nil {
		t.Fatal("accepted duplicate package")
	}
	if _, err := buildPatchInstallCommand("pacman", pkgs); err == nil {
		t.Fatal("expected unsupported package manager error")
	}
}

func TestPatchInputValidationPatterns(t *testing.T) {
	for _, ok := range []string{"openssl", "libssl3", "golang.org/x/net", "python3.11"} {
		if !packageNamePattern.MatchString(ok) {
			t.Fatalf("package name %q should be accepted", ok)
		}
	}
	for _, bad := range []string{"../../etc/passwd", "openssl;rm -rf /", "$(id)", "pkg name"} {
		if packageNamePattern.MatchString(bad) {
			t.Fatalf("package name %q should be rejected", bad)
		}
	}
	for _, ok := range []string{"3.0.2-1.oc9", "1:2.4.57-2.el9", "5.10.0~rc1"} {
		if !patchVersionPattern.MatchString(ok) {
			t.Fatalf("version %q should be accepted", ok)
		}
	}
	for _, bad := range []string{"3.0.2; rm -rf /", "$(id)", "1.0 2.0"} {
		if patchVersionPattern.MatchString(bad) {
			t.Fatalf("version %q should be rejected", bad)
		}
	}
}

func TestWorkflowsDefaultDeny(t *testing.T) {
	for _, action := range []string{"patch_apply", "reboot", "file_distribute"} {
		r, restart := executeOpsTask(context.Background(), config.ControlPlaneConfig{}, t.TempDir(), OpsTask{Action: action, Payload: []byte(`{}`)}, nil, 7, logx.Nop(), nil, nil)
		if restart || r.Status != OpsStatusDenied || !strings.HasPrefix(r.Message, "DENIED_BY_LOCAL_POLICY:") {
			t.Fatalf("%s %+v", action, r)
		}
	}
	for _, delay := range []string{`{}`, `{"delay_sec":0}`, `{"delay_sec":45}`, `{"delay_sec":3601}`} {
		r, _ := executeReboot(context.Background(), config.ControlPlaneConfig{AllowReboot: true}, OpsTask{Payload: []byte(delay)}, nil)
		if r.Status != "failed" || !strings.Contains(r.Message, "delay") {
			t.Fatalf("%s: %+v", delay, r)
		}
	}
}
func TestDistributionRootAndAtomicRename(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	source := filepath.Join(other, "file")
	if err := os.WriteFile(source, []byte("verified"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, root + "2/secret", root + "/a/../b", source, "relative", root + "//x"} {
		if _, _, ok := distributionPath([]string{root}, path); ok {
			t.Fatal("bad path accepted", path)
		}
	}
	dest := filepath.Join(root, "nested", "delivery")
	_, rel, ok := distributionPath([]string{root}, dest)
	if !ok {
		t.Fatal("valid path rejected")
	}
	if _, err := placeArtifact(source, root, rel, 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dest); err != nil || string(b) != "verified" {
		t.Fatalf("%q %v", b, err)
	}
	if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("mode: %v %v", info, err)
	}
	if err := os.Symlink(other, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, filepath.Join(root, "symlink")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"link/write", "symlink", "../outside"} {
		if _, err := placeArtifact(source, root, path, 0644); err == nil {
			t.Fatal("unsafe placement", path)
		}
	}
	if _, err := os.Stat(filepath.Join(other, "write")); !os.IsNotExist(err) {
		t.Fatal("wrote outside root")
	}
}
func TestPatchTriggersFreshInventory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	uploads := make(chan struct{}, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploads <- struct{}{}
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	trigger := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runInventoryCollectorLoop(ctx, client, func() uint64 { return 7 }, 6*time.Hour, time.Second, logx.Nop(), func() Inventory { return Inventory{OSKernel: "test"} }, trigger)
	}()
	defer func() { cancel(); <-done }()
	for i := 0; i < 2; i++ {
		if i > 0 {
			trigger <- struct{}{}
		}
		select {
		case <-uploads:
		case <-time.After(3 * time.Second):
			t.Fatal("inventory upload missing", i)
		}
	}
}
