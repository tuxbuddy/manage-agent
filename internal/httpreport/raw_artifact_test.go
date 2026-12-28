package httpreport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadTaskArtifactRejectsUnsafeRawURLs(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"file scheme", "file:///etc/passwd", "scheme must be http or https"},
		{"gopher scheme", "gopher://example.com/artifact", "scheme must be http or https"},
		{"userinfo", "http://user:pass@example.com/artifact", "must not contain userinfo"},
		{"ipv4 metadata", "http://169.254.169.254/latest/meta-data", "metadata"},
		{"alibaba metadata", "http://100.100.100.200/latest/meta-data", "metadata"},
		{"azure metadata", "http://168.63.129.16/machine?comp=goalstate", "metadata"},
		{"ipv6 metadata", "http://[fd00:ec2::254]/latest/meta-data", "metadata"},
		{"mapped ipv4 metadata", "http://[::ffff:169.254.169.254]/latest/meta-data", "metadata"},
		{"link local with zone", "http://[fe80::1%25eth0]/latest/meta-data", "metadata"},
		{"google metadata name", "http://metadata.google.internal/computeMetadata/v1/", "metadata"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "artifact")
			err := downloadTaskArtifactWithLimit(context.Background(), nil, 0, 0, tt.url, target, 1024)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tt.want)) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
			if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("target should not exist after rejected URL: %v", statErr)
			}
		})
	}
}

func TestDownloadTaskArtifactRejectsRedirectToMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/iam/security-credentials/", http.StatusFound)
	}))
	defer server.Close()

	target := filepath.Join(t.TempDir(), "artifact")
	err := downloadTaskArtifactWithLimit(context.Background(), nil, 0, 0, server.URL+"/artifact", target, 1024)
	if err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("error = %v, want metadata redirect rejection", err)
	}
	if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("target should not exist after rejected redirect: %v", statErr)
	}
}

func TestDownloadTaskArtifactEnforcesSizeLimit(t *testing.T) {
	tests := []struct {
		name    string
		chunked bool
		body    string
		limit   int64
		wantErr bool
	}{
		{"exact limit", false, "12345", 5, false},
		{"content length over limit", false, "123456", 5, true},
		{"chunked body over limit", true, "123456", 5, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.chunked {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				}
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()

			target := filepath.Join(t.TempDir(), "artifact")
			err := downloadTaskArtifactWithLimit(context.Background(), nil, 0, 0, server.URL+"/artifact", target, tt.limit)
			if tt.wantErr {
				if !errors.Is(err, errArtifactTooLarge) {
					t.Fatalf("error = %v, want errArtifactTooLarge", err)
				}
				if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("oversized target should be removed: %v", statErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("download: %v", err)
			}
			data, err := os.ReadFile(target)
			if err != nil || string(data) != tt.body {
				t.Fatalf("content = %q err=%v, want %q", data, err, tt.body)
			}
		})
	}
}

func TestDownloadTaskArtifactFailureRemovesTarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failed", http.StatusBadGateway)
	}))
	defer server.Close()

	target := filepath.Join(t.TempDir(), "artifact")
	err := downloadTaskArtifactWithLimit(context.Background(), nil, 0, 0, server.URL, target, 1024)
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("error = %v, want HTTP 502", err)
	}
	if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed target should be removed: %v", statErr)
	}
}

func TestDownloadTaskArtifactRequiresClientForArtifactID(t *testing.T) {
	target := filepath.Join(t.TempDir(), "artifact")
	err := downloadTaskArtifactWithLimit(context.Background(), nil, 1, 9, "", target, 1024)
	if err == nil || !strings.Contains(err.Error(), "control-plane client") {
		t.Fatalf("error = %v, want missing client error", err)
	}
	if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("target should not exist when client is missing: %v", statErr)
	}
}

func TestRawArtifactURLAllowsPrivateAndLoopbackServers(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:8080/artifact",
		"https://10.10.10.20/artifacts/a",
		"http://100.64.0.10/artifacts/a",
		"https://artifacts.example.com/a",
	} {
		if _, err := validateRawArtifactURL(raw); err != nil {
			t.Errorf("validateRawArtifactURL(%q): %v", raw, err)
		}
	}
}

func TestForbiddenMetadataIP(t *testing.T) {
	for _, raw := range []string{
		"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16",
		"fd00:ec2::254", "fe80::1", "::ffff:169.254.169.254", "0.0.0.0",
	} {
		if !forbiddenMetadataIP(net.ParseIP(raw)) {
			t.Errorf("forbiddenMetadataIP(%s) = false, want true", raw)
		}
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "8.8.8.8", "fd00::1"} {
		if forbiddenMetadataIP(net.ParseIP(raw)) {
			t.Errorf("forbiddenMetadataIP(%s) = true, want false", raw)
		}
	}
}
