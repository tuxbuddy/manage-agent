package selfupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCAPoolErrorsVisible(t *testing.T) {
	if _, err := loadCAPool(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing ca_file must return error")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCAPool(bad); err == nil || !strings.Contains(err.Error(), "no valid certificate") {
		t.Fatalf("invalid ca_file err = %v, want no valid certificate", err)
	}
}
