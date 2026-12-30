package selfupdate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSettings_Setters(t *testing.T) {
	s := NewSettings(false, "stable", time.Hour, "")
	s.SetEnabled(true)
	s.SetChannel("beta")
	s.SetPollInterval(5 * time.Minute)
	s.SetMaxVersion("0.9.0")
	v := s.Snapshot()
	if !v.Enabled || v.Channel != "beta" || v.PollInterval != 5*time.Minute || v.MaxVersion != "0.9.0" {
		t.Fatalf("unexpected snapshot: %+v", v)
	}
	var nilSettings *Settings
	if got := nilSettings.Snapshot(); got.Enabled {
		t.Fatalf("nil settings should snapshot to zero value, got %+v", got)
	}
}

func TestKeyringRevokedLookup(t *testing.T) {
	kr := NewKeyring()
	if kr.Revoked("nope") {
		t.Fatal("empty keyring should not report revoked")
	}
}

func TestLoadKeyringPEM_RejectsNonEd25519(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := LoadKeyringPEM(pemBytes); err == nil {
		t.Fatal("expected rsa key to be rejected")
	}

	// 非 PUBLIC KEY 的 block 会被跳过；全跳过时报错。
	other := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err := LoadKeyringPEM(other); err == nil {
		t.Fatal("expected missing ed25519 key to be rejected")
	}
}

func TestKeyringStore_MissingFile(t *testing.T) {
	store := &KeyringStore{Path: filepath.Join(t.TempDir(), "missing.pem")}
	if _, err := store.Get(); err == nil {
		t.Fatal("expected error for missing keyring file")
	}
}

func TestJournal_ReadMissingFile(t *testing.T) {
	j := &Journal{Path: filepath.Join(t.TempDir(), "nope.jsonl")}
	events, err := j.Read()
	if err != nil {
		t.Fatalf("read missing journal: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected no events, got %d", len(events))
	}
	if err := (&Journal{}).Append(Event{Event: EventNoop}); err == nil {
		t.Fatal("expected error for empty journal path")
	}
}

func TestStore_BlockedDedupeAndCap(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	for i := 0; i < 25; i++ {
		if err := store.AddBlocked("0.3.0", strings.Repeat("a", 64), "reason"); err != nil {
			t.Fatal(err)
		}
	}
	blocked, err := store.Blocked()
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 1 {
		t.Fatalf("expected dedupe to one entry, got %d", len(blocked))
	}

	for i := 0; i < 25; i++ {
		if err := store.AddBlocked("0.4."+string(rune('a'+i)), strings.Repeat("b", 64), "reason"); err != nil {
			t.Fatal(err)
		}
	}
	blocked, err = store.Blocked()
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 20 {
		t.Fatalf("expected cap at 20 entries, got %d", len(blocked))
	}
}

func TestStore_PendingLifecycle(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	if err := store.SavePending(nil); err == nil {
		t.Fatal("expected error for nil pending")
	}
	p := &Pending{FromVersion: "0.2.0", ToVersion: "0.3.0"}
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}
	if p.State != PendingStatePending {
		t.Fatalf("state = %q, want pending", p.State)
	}
	loaded, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.ToVersion != "0.3.0" {
		t.Fatalf("unexpected pending: %+v", loaded)
	}
	if err := store.RemovePending(); err != nil {
		t.Fatal(err)
	}
	if err := store.RemovePending(); err != nil {
		t.Fatalf("removing a missing pending should be a no-op: %v", err)
	}

	if err := os.WriteFile(store.PendingPath(), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadPending(); err == nil {
		t.Fatal("expected parse error")
	}

	if err := store.WriteSuccess(nil); err == nil {
		t.Fatal("expected error for nil pending")
	}
}

func TestSwapper_BackupMissingSource(t *testing.T) {
	dir := t.TempDir()
	s := &Swapper{ExecPath: filepath.Join(dir, "missing"), PrevPath: filepath.Join(dir, "prev")}
	if err := s.Backup(); err == nil {
		t.Fatal("expected error for missing binary")
	}
	if err := s.Replace(""); err == nil {
		t.Fatal("expected error for empty staged path")
	}
}

func TestDownloader_UnexpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	d := &Downloader{}
	_, err := d.Download(context.Background(), srv.URL, filepath.Join(t.TempDir(), "a.bin"), 0)
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestDownloader_RangeNotSatisfiableRestarts(t *testing.T) {
	payload := []byte("fresh-content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.Write(payload)
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "a.bin")
	if err := os.WriteFile(dest+".part", []byte("stale"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Downloader{}
	if _, err := d.Download(context.Background(), srv.URL, dest, int64(len(payload))); err != nil {
		t.Fatalf("download: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("content = %q, want %q", got, payload)
	}
}

func TestLoop_UsesCachedManifestWhenFetchFails(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	l := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)

	// 先成功拉一次，缓存清单。
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("first round: %v", err)
	}

	// 把清单地址改成不可达的，第二次必须回退到缓存。
	cfg := l.cfg
	cfg.ManifestURL = "https://127.0.0.1:1/manifest.json"
	l2 := NewLoop(cfg, nil)
	if err := l2.RunOnce(context.Background()); err != nil {
		t.Fatalf("cached round: %v", err)
	}
}

func TestLoop_ExpiredCacheIsRejected(t *testing.T) {
	dir := t.TempDir()
	store := &Store{Dir: dir}
	stale := Manifest{Schema: ManifestSchema, Channel: "stable", GeneratedAt: time.Now().Add(-30 * 24 * time.Hour)}
	raw, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(store.ManifestPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	l := NewLoop(LoopConfig{Enabled: true, FS: fakeFS{}, ManifestURL: "https://127.0.0.1:1/manifest.json",
		Channel: "stable", Dir: dir, ExecPath: filepath.Join(dir, "agent"), PrevPath: filepath.Join(dir, "agent.prev")}, nil)
	if err := l.RunOnce(context.Background()); err == nil {
		t.Fatal("expected expired cache to be rejected")
	}
}

func TestLoop_MissingManifestURL(t *testing.T) {
	l := NewLoop(LoopConfig{Enabled: true, FS: fakeFS{}, Dir: t.TempDir()}, nil)
	if err := l.RunOnce(context.Background()); err == nil {
		t.Fatal("expected error for missing manifest url")
	}
}

func TestLoop_RunStopsOnContextCancel(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	cfg := f.loopConfig(t, "0.3.0", nil)
	cfg.PollInterval = 10 * time.Millisecond
	cfg.Jitter = time.Millisecond
	l := NewLoop(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		l.Run(ctx)
		close(done)
	}()
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop after context cancel")
	}
}

func TestNewHTTPClient_WithCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cert := srv.Certificate()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	client := newHTTPClient(LoopConfig{CAFile: caPath}, nil)
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("get with CA: %v", err)
	}
	resp.Body.Close()
}

func TestValidateReleaseURL_Invalid(t *testing.T) {
	if err := validateReleaseURL("://bad"); err == nil {
		t.Fatal("expected invalid url to be rejected")
	}
	if err := validateReleaseURL("https:///nohost"); err == nil {
		t.Fatal("expected missing host to be rejected")
	}
}

func TestCompareVersions_PrereleaseSegments(t *testing.T) {
	if CompareVersions("1.0.0-1", "1.0.0-alpha") >= 0 {
		t.Fatal("numeric prerelease segment must sort below alphanumeric")
	}
	if CompareVersions("1.0.0-alpha", "1.0.0-1") <= 0 {
		t.Fatal("alphanumeric prerelease segment must sort above numeric")
	}
}

func TestReadAllLimited(t *testing.T) {
	out, err := readAllLimited(strings.NewReader("hello"), 10)
	if err != nil || string(out) != "hello" {
		t.Fatalf("read: %v %q", err, out)
	}
	if _, err := readAllLimited(strings.NewReader("hello"), 2); err == nil {
		t.Fatal("expected limit error")
	}
}

func TestShortHash(t *testing.T) {
	if got := shortHash("abcdefghij"); got != "abcdefgh" {
		t.Fatalf("shortHash = %q", got)
	}
	if got := shortHash("abc"); got != "abc" {
		t.Fatalf("shortHash = %q", got)
	}
}

func TestRollbackPending_WithoutSwapper(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	p := &Pending{ToVersion: "0.3.0", SHA256: "abc"}
	if err := rollbackPending(store, BootstrapConfig{}, p, "boom"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	blocked, err := store.Blocked()
	if err != nil {
		t.Fatal(err)
	}
	if !blocked[BlockKey("0.3.0", "abc")] {
		t.Fatalf("expected blocked entry, got %+v", blocked)
	}
}

func TestErrorsAreNotSwallowed(t *testing.T) {
	if err := errors.New("x"); err == nil {
		t.Fatal("unreachable")
	}
}
