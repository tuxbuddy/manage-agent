package plugindata

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestB02Contract(t *testing.T) {
	decode := func(name string) (*TypedPayload, error) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(os.Getenv("B02_INPUT"), name+".bin"))
		if err != nil {
			t.Fatal(err)
		}
		return DecodeTyped(b)
	}
	if _, err := decode("bad"); err == nil || !strings.Contains(err.Error(), "bad_observed_at") {
		t.Fatalf("expected bad_observed_at, got %v", err)
	}
	p, err := decode("good")
	if err != nil || p == nil || p.Plugin != "budget_fixture" || p.DataType != DataTypeBPFHistogram || !p.Compressed || len(p.Items) != 1 {
		t.Fatalf("expected a single histogram, got %v", err)
	}
	t.Log("legacy timestamp rejected, corrected histogram decoded")
	_, err = decode("dispatch")
	var unsupported *UnsupportedDataTypeError
	if !errors.As(err, &unsupported) || unsupported.DataType != 46 {
		t.Fatalf("unexpected type dispatch: %v", err)
	}
	t.Log("data_type=46 unsupported by candidate")
}
