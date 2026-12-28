package httpreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"testing"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/sensorline"
)

var writeC06 = flag.Bool("c06.write", false, "regenerate the reviewed offline frames only")

type sampleFrame struct {
	ID       string `json:"event_id"`
	Node     string `json:"node"`
	Received string `json:"received_at"`
	Payload  []byte `json:"plugin_data_zlib"`
}

// The current daemon adapter must not reinterpret security-event/v1 as BPF.
// The second half probes the existing encoder in isolation, including negative
// examples that a real plugin rejects. Nothing is sent or spooled.
func TestSecuritySensorFrameReview(t *testing.T) {
	const root = "../testdata/c06/"
	raw, err := os.ReadFile(root + "samples.json")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "9f3aacd4c1a9cea33629156edeb08e8b138d5c9c24f339f40a75485a41a5a7ed" {
		t.Fatal("review changes to upstream samples")
	}
	var input struct {
		Source     string
		Version    string
		Type       int `json:"data_type"`
		Deliveries []struct {
			ID       string `json:"event_id"`
			Node     string
			Received string `json:"received_at"`
			Event    json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	if input.Source != "security-sensor" || input.Version != "v1.0.0" || input.Type != 46 || len(input.Deliveries) != 12 {
		t.Fatal("invalid fixture")
	}
	rec := &recordingSink{}
	sink := NewBPFStreamSink(t.Context(), rec, logx.Nop(), BPFStreamOptions{})
	defer sink.Close()
	var current []sampleFrame
	for _, d := range input.Deliveries {
		var body bytes.Buffer
		if err := json.Compact(&body, d.Event); err != nil {
			t.Fatal(err)
		}
		record := sensorline.Classify(body.String())
		if record.Kind != sensorline.KindOther {
			t.Fatalf("review new daemon handling of %s", d.ID)
		}
		sink.HandleBPFStreamRecord(input.Source, input.Version, record)
		frame, err := encodeBPFPluginData(input.Source, input.Version, 46, body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		current = append(current, sampleFrame{d.ID, d.Node, d.Received, frame})
	}
	sink.FlushBPFStream(input.Source)
	if rec.len() != 0 {
		t.Fatalf("unexpected BPF reports: %d", rec.len())
	}
	if *writeC06 {
		data, err := json.MarshalIndent(current, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+"frames.json", append(data, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := os.ReadFile(root + "frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var frames []sampleFrame
	if err := json.Unmarshal(saved, &frames); err != nil || len(frames) != len(current) {
		t.Fatalf("invalid frame archive: %v", err)
	}
	for i, example := range input.Deliveries {
		for _, f := range []sampleFrame{frames[i], current[i]} {
			if f.ID != example.ID || f.Node != example.Node || f.Received != example.Received {
				t.Fatalf("envelope drift at %d", i)
			}
			pd := decodePluginPayload(t, f.Payload)
			var body bytes.Buffer
			if err := json.Compact(&body, example.Event); err != nil {
				t.Fatal(err)
			}
			if pd.Name != input.Source || pd.Version != input.Version || pd.DataType != 46 ||
				len(pd.Data) != 1 || !bytes.Equal(pd.Data[0], body.Bytes()) {
				t.Fatalf("wire drift at %d", i)
			}
			if classifyTelemetry(f.Payload) != tierMetrics || telemetryTierForDataType(pd.DataType) != tierMetrics {
				t.Fatal("revisit C06 spool retention and delivery evidence after any routing change")
			}
		}
	}
	t.Log("native security lines reported=0; encoder-only frames=12; type=46 classification=metrics")
}
