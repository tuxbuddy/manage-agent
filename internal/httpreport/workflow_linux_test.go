package httpreport

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/config"
)

// This fixture uses only an isolated PATH. It cannot resolve a host package
// manager or a real shutdown utility, including during CI on a package host.
func TestNativePatchFixture(t *testing.T) {
	pm := detectPackageManager()
	if pm == "" {
		t.Skip("no package manager on this platform")
	}
	work := t.TempDir()
	if err := os.Symlink("/bin/sh", filepath.Join(work, "sh")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", work)
	t.Setenv("OCM_HOST_ROOT", "")
	t.Setenv("TEST_PKG_DIR", work)
	write := func(name, command string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(work, name), []byte("#!/bin/sh\nset -eu\n"+command+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	start, end := "1.0-3.el9", "1.1-1.el9"
	if pm == "apt" {
		start, end = "1:1.0-1", "1:1.1-1"
	}
	t.Setenv("START_VERSION", start)
	t.Setenv("END_VERSION", end)
	query := `v="$START_VERSION"
if [ -f "$TEST_PKG_DIR/applied" ]; then v="$END_VERSION"; fi
`
	write("rpm", query+`printf '0:%s\n' "$v"`)
	write("dpkg-query", query+`printf 'ii |%s\n' "$v"`)
	install := `printf '%s' "$*" > "$TEST_PKG_DIR/args"
: > "$TEST_PKG_DIR/applied"`
	for _, exe := range []string{"apt-get", "dnf", "yum"} {
		write(exe, install)
	}
	cfg := config.ControlPlaneConfig{AllowPatchApply: true, EnableInventory: true}
	invoke := func(expected string) OpsReport {
		payload, err := json.Marshal(patchApplyPayload{Packages: []patchPackageSpec{{Name: "edge-pkg", Version: end, Expected: expected}}})
		if err != nil {
			t.Fatal(err)
		}
		r, _ := executeOpsTask(t.Context(), cfg, work, OpsTask{Action: "patch_apply", Payload: payload}, nil, 7, logx.Nop(), nil, nil)
		return r
	}
	if r := invoke("1.0-1"); r.Status != "failed" {
		t.Fatal("inventory drift accepted", r)
	}
	if _, err := os.Stat(filepath.Join(work, "args")); !os.IsNotExist(err) {
		t.Fatal("installer invoked before precondition")
	}
	r := invoke(start)
	var receipt struct{ Before, After map[string]string }
	if r.Status != "success" || json.Unmarshal(r.Result, &receipt) != nil || receipt.Before["edge-pkg"] != start || receipt.After["edge-pkg"] != end {
		t.Fatalf("%s: %s %s %s", pm, r.Status, r.Message, r.Result)
	}
	want := "install -y -- edge-pkg-" + end
	if pm == "apt" {
		want = "install -y -- edge-pkg=" + end
	}
	if raw, err := os.ReadFile(filepath.Join(work, "args")); err != nil || string(raw) != want {
		t.Fatalf("wrong installer arguments %q %v", raw, err)
	}
	t.Logf("%s before=%s after=%s", pm, start, end)
}

func TestDistributedArtifactRoundTrip(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "settings.ini")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	data := []byte("port=8123\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/agents/7/") || !strings.Contains(r.URL.Path, "/artifacts/9") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	cfg := config.ControlPlaneConfig{BaseURL: server.URL, AllowFileDistribute: true, DistributionRoots: []string{root}}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(hash string) OpsReport {
		payload, err := json.Marshal(fileDistributePayload{ArtifactID: 9, TargetPath: target, Mode: "0600", SHA256: hash})
		if err != nil {
			t.Fatal(err)
		}
		r, _ := executeOpsTask(t.Context(), cfg, root, OpsTask{Action: "file_distribute", Payload: payload}, client, 7, logx.Nop(), nil, nil)
		return r
	}
	if r := invoke(strings.Repeat("0", 64)); r.Status != "failed" {
		t.Fatal(r)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep" {
		t.Fatal("bad checksum overwrote target")
	}
	if r := invoke(fmt.Sprintf("%x", sha256.Sum256(data))); r.Status != "success" {
		t.Fatal(r)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != string(data) {
		t.Fatal("invalid delivered file")
	}
	if st, err := os.Stat(target); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("wrong mode")
	}
}
