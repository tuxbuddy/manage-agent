package httpreport

import (
	"os"
	"path/filepath"
	"testing"
)

// Pin the negative boundary so an unknown frame is never reported as a working event path.
func TestB02Contract(t *testing.T) {
	for _, c := range []struct {
		file string
		dt   int
		tier telemetryTier
	}{{"good.bin", 41, tierEvents}, {"dispatch.bin", 46, tierMetrics}} {
		b, err := os.ReadFile(filepath.Join(os.Getenv("B02_INPUT"), c.file))
		if err != nil {
			t.Fatal(err)
		}
		if int(decodePluginDataType(b)) != c.dt || classifyTelemetry(b) != c.tier {
			t.Fatalf("unexpected %s classification", c.file)
		}
		t.Logf("data_type=%d tier=%s", c.dt, c.tier)
	}
}
