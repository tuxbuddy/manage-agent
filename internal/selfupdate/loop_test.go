package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// fakeELF 造一个形状合法的 ELF 头（够 VerifyBinaryShape 判定即可）。
func fakeELF() []byte {
	buf := make([]byte, 128)
	copy(buf, []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2
	machine, ok := elfMachine(runtime.GOARCH)
	if !ok {
		machine = 183
	}
	binary.LittleEndian.PutUint16(buf[18:20], machine)
	return buf
}

type loopFixture struct {
	dir      string
	execPath string
	prevPath string
	keysPath string
	srv      *httptest.Server
	priv     ed25519.PrivateKey
	payload  []byte
}

// signMode 决定清单条目的签名形态：valid / wrongkey / unsigned。
func newLoopFixture(t *testing.T, version, signMode string) *loopFixture {
	t.Helper()
	dir := t.TempDir()
	f := &loopFixture{
		dir:      filepath.Join(dir, "selfupdate"),
		execPath: filepath.Join(dir, "manage-agent"),
		prevPath: filepath.Join(dir, "manage-agent.prev"),
		keysPath: filepath.Join(dir, "release-keys.pem"),
		payload:  fakeELF(),
	}
	if err := os.WriteFile(f.execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.prevPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.priv = priv
	if err := os.WriteFile(f.keysPath, []byte(publicPEM(t, pub)), 0o600); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256(f.payload)
	rel := Release{
		Version:    version,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		URL:        "", // 下面填 srv.URL
		SHA256:     hex.EncodeToString(sum[:]),
		Size:       int64(len(f.payload)),
		KeyID:      KeyIDFor(pub),
		ReleasedAt: time.Now().UTC(),
	}

	mux := http.NewServeMux()
	var manifestJSON []byte
	f.srv = httptest.NewTLSServer(mux)
	rel.URL = f.srv.URL + "/agent.bin"
	switch signMode {
	case "valid":
		sig, err := SignRelease(rel, priv)
		if err != nil {
			t.Fatal(err)
		}
		rel.Signature = sig
	case "wrongkey":
		// 用一把不在 keyring 里的私钥签名：条目格式合法，但验签必须失败。
		_, otherPriv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignRelease(rel, otherPriv)
		if err != nil {
			t.Fatal(err)
		}
		rel.Signature = sig
	}
	manifestJSON, err = json.Marshal(Manifest{
		Schema:      ManifestSchema,
		Channel:     "stable",
		GeneratedAt: time.Now().UTC(),
		Releases:    []Release{rel},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write(manifestJSON)
	})
	mux.HandleFunc("/agent.bin", func(w http.ResponseWriter, r *http.Request) {
		w.Write(f.payload)
	})
	t.Cleanup(f.srv.Close)
	return f
}

func (f *loopFixture) loopConfig(t *testing.T, currentVersion string, fs FileSystem) LoopConfig {
	t.Helper()
	// 模拟被升级的主机，不继承运行测试的容器标记。容器用例显式传入自己的文件系统。
	if fs == nil {
		fs = fakeFS{}
	}
	return LoopConfig{
		Enabled:            true,
		ManifestURL:        f.srv.URL + "/manifest.json",
		Channel:            "stable",
		KeysFile:           f.keysPath,
		InsecureSkipVerify: true,
		Dir:                f.dir,
		ExecPath:           f.execPath,
		PrevPath:           f.prevPath,
		CurrentVersion:     currentVersion,
		ExitFunc:           func(int) {},
		FS:                 fs,
	}
}

func journalEvents(t *testing.T, dir string) []Event {
	t.Helper()
	events, err := (&Journal{Path: filepath.Join(dir, "journal.jsonl")}).Read()
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func hasEvent(events []Event, name string) bool {
	for _, e := range events {
		if e.Event == name {
			return true
		}
	}
	return false
}

func TestLoop_UpgradeSuccess(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	exited := -1
	cfg := f.loopConfig(t, "0.2.0", nil)
	cfg.ExitFunc = func(code int) { exited = code }
	l := NewLoop(cfg, nil)

	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}

	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cur, f.payload) {
		events, _ := (&Journal{Path: filepath.Join(f.dir, "journal.jsonl")}).Read()
		t.Fatalf("binary not replaced: len=%d events=%+v", len(cur), events)
	}
	if exited != 0 {
		t.Fatalf("expected exit(0), got %d", exited)
	}

	pending, err := (&Store{Dir: f.dir}).LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if pending == nil || pending.ToVersion != "0.3.0" || pending.State != PendingStatePending {
		t.Fatalf("unexpected pending: %+v", pending)
	}

	events := journalEvents(t, f.dir)
	for _, want := range []string{EventFetched, EventSelected, EventReplaced} {
		if !hasEvent(events, want) {
			t.Fatalf("missing journal event %q in %+v", want, events)
		}
	}
}

func TestLoop_ContainerCheckUsesHostByDefault(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	loop := NewLoop(LoopConfig{Enabled: true, Dir: t.TempDir()}, nil)
	if !DetectContainer(loop.fs) {
		t.Fatal("default filesystem must retain container detection")
	}
}

func TestLoop_ContainerRefused(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	fs := fakeFS{files: map[string][]byte{"/.dockerenv": nil}}
	l := NewLoop(f.loopConfig(t, "0.2.0", fs), nil)

	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary must not be replaced in container: %q", cur)
	}
	if !hasEvent(journalEvents(t, f.dir), EventDeferred) {
		t.Fatal("expected deferred event")
	}
}

func TestLoop_NoopWhenUpToDate(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	l := NewLoop(f.loopConfig(t, "0.3.0", nil), nil)

	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary must not be replaced when up to date: %q", cur)
	}
	if !hasEvent(journalEvents(t, f.dir), EventNoop) {
		t.Fatal("expected noop event")
	}
}

func TestLoop_BadSignatureRejected(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "wrongkey")
	l := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)

	err := l.RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected signature rejection error")
	}
	cur, readErr := os.ReadFile(f.execPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary must not be replaced: %q", cur)
	}
	if !hasEvent(journalEvents(t, f.dir), EventSignatureRejected) {
		t.Fatal("expected signature_rejected event")
	}
}

func TestLoop_DisabledDoesNothing(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	cfg := f.loopConfig(t, "0.2.0", nil)
	cfg.Enabled = false
	l := NewLoop(cfg, nil)
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary must not be touched when disabled: %q", cur)
	}
}
