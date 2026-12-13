package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDownloader_Download(t *testing.T) {
	payload := []byte(strings.Repeat("manage-agent-binary", 64))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "staging", "agent.bin")
	d := &Downloader{}
	sum, err := d.Download(context.Background(), srv.URL, dest, int64(len(payload)))
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	want := sha256.Sum256(payload)
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("sha mismatch: %s", sum)
	}
	got, err := os.ReadFile(dest)
	if err != nil || len(got) != len(payload) {
		t.Fatalf("dest content wrong: %v len=%d", err, len(got))
	}
}

func TestDownloader_Resume(t *testing.T) {
	payload := []byte(strings.Repeat("abcdefgh", 32))
	var sawRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRange = r.Header.Get("Range")
		if sawRange != "" {
			off := 100
			if len(sawRange) > len("bytes=") {
				fmt.Sscanf(sawRange, "bytes=%d-", &off)
			}
			w.WriteHeader(http.StatusPartialContent)
			w.Write(payload[off:])
			return
		}
		w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "agent.bin")
	if err := os.WriteFile(dest+".part", payload[:100], 0o755); err != nil {
		t.Fatal(err)
	}
	d := &Downloader{}
	if _, err := d.Download(context.Background(), srv.URL, dest, int64(len(payload))); err != nil {
		t.Fatalf("resume download: %v", err)
	}
	if sawRange != "bytes=100-" {
		t.Fatalf("expected Range header, got %q", sawRange)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("resumed content mismatch: len=%d want=%d", len(got), len(payload))
	}
}

func TestDownloader_SizeMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("short"))
	}))
	defer srv.Close()
	d := &Downloader{}
	_, err := d.Download(context.Background(), srv.URL, filepath.Join(t.TempDir(), "a.bin"), 999)
	if err == nil {
		t.Fatal("expected size mismatch error")
	}
}

func TestDownloader_InsufficientSpace(t *testing.T) {
	d := &Downloader{MinFreeMB: 10, StatFS: func(string) (uint64, error) { return 1024, nil }}
	_, err := d.Download(context.Background(), "https://example.invalid/a.bin", filepath.Join(t.TempDir(), "a.bin"), 0)
	if err == nil || !strings.Contains(err.Error(), "insufficient free space") {
		t.Fatalf("expected insufficient space error, got %v", err)
	}
}

func TestDownloader_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Write([]byte("late"))
	}))
	defer srv.Close()
	d := &Downloader{Timeout: 50 * time.Millisecond}
	_, err := d.Download(context.Background(), srv.URL, filepath.Join(t.TempDir(), "a.bin"), 0)
	if err == nil {
		t.Fatal("expected timeout error")
	}
}
