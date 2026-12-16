package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

func TestEncodeRelayAuditBatch(t *testing.T) {
	events := []relay.OpenAuditEvent{
		{TraceID: "t1", NodeID: "/a", Origin: "/a", Target: "/a/b", Service: "http", Result: "ok", DurationMs: 12, Bytes: 34, ObservedAt: "2026-12-16T00:00:00Z"},
		{TraceID: "t2", NodeID: "/a", Origin: "/a", Target: "/a/b", Service: "http", Result: "denied", DurationMs: 0, Bytes: 0, ObservedAt: "2026-12-16T00:00:01Z"},
	}
	frame, err := encodeRelayAuditBatch(events)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("zlib reader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	var pd agent.PluginData
	if err := proto.Unmarshal(raw, &pd); err != nil {
		t.Fatalf("unmarshal PluginData: %v", err)
	}
	if pd.Name != "relay" || int32(pd.DataType) != 43 || len(pd.Data) != 1 {
		t.Fatalf("PluginData shell = name:%q type:%v data:%d", pd.Name, pd.DataType, len(pd.Data))
	}
	var decoded []relay.OpenAuditEvent
	if err := json.Unmarshal(pd.Data[0], &decoded); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if len(decoded) != 2 || decoded[0].TraceID != "t1" || decoded[1].Result != "denied" {
		t.Fatalf("decoded events = %+v", decoded)
	}
}

func TestAuditReporterDisabledAndFlush(t *testing.T) {
	if r := newAuditReporter(context.Background(), config.Config{Audit: config.AuditConfig{Enabled: false}}, slog.Default()); r != nil {
		t.Fatalf("disabled audit reporter must be nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	pushed := make(chan []byte, 4)
	r := &auditReporter{
		ch:     make(chan relay.OpenAuditEvent, 4),
		push:   func(_ string, data []byte) error { pushed <- data; return nil },
		log:    slog.Default(),
		cancel: cancel,
	}
	r.wg.Add(1)
	go func() { defer r.wg.Done(); r.run(ctx) }()
	r.Sink(relay.OpenAuditEvent{TraceID: "t1", Origin: "/a", Target: "/a/b", Service: "http", Result: "ok"})
	r.Sink(relay.OpenAuditEvent{TraceID: "t2", Origin: "/a", Target: "/a/b", Service: "http", Result: "denied"})
	r.Close()
	select {
	case frame := <-pushed:
		if len(frame) == 0 {
			t.Fatal("empty pushed frame")
		}
	case <-time.After(time.Second):
		t.Fatal("audit reporter did not flush on close")
	}
}
