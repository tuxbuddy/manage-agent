package emit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
)

// histJSON 构造两桶累计直方图（slot 计数形式，经 histolog 语义）。
func histJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"buckets": []any{
			map[string]any{"le": json.Number("8"), "count": json.Number("3")},
			map[string]any{"le": json.Number("16"), "count": json.Number("10")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestEmitEventValidLine 校验事件行通过黄金向量同一校验器。
func TestEmitEventValidLine(t *testing.T) {
	var buf bytes.Buffer
	em := New(&buf, "", "node-a")
	if err := em.EmitEvent("net.tcp_retrans", 3, bpfevent.EventOptions{
		Labels: map[string]any{"family": "v4"},
	}); err != nil {
		t.Fatalf("EmitEvent: %v", err)
	}
	line := strings.TrimSpace(buf.String())
	if err := bpfevent.ValidateEvent([]byte(line)); err != nil {
		t.Fatalf("事件行未通过校验: %v\n%s", err, line)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatal(err)
	}
	if obj["source"] != bpfevent.DefaultSource {
		t.Fatalf("默认 source 应为 %s，got %v", bpfevent.DefaultSource, obj["source"])
	}
	if obj["resource_id"] != "node-a" {
		t.Fatalf("resource_id 应为 node-a，got %v", obj["resource_id"])
	}
}

// TestEmitHistogramBatchContract 校验批次：事件 value=p99、产物 ref 配对、空直方图跳过。
func TestEmitHistogramBatchContract(t *testing.T) {
	var buf bytes.Buffer
	em := New(&buf, "", "node-a")
	err := em.EmitHistogramBatch("blockio.latency", histJSON(t), bpfevent.EventOptions{
		Labels: map[string]any{"dev": "254:1"},
	}, map[string]any{"iops": 10})
	if err != nil {
		t.Fatalf("EmitHistogramBatch: %v", err)
	}

	sc := bufio.NewScanner(&buf)
	var event, artifact map[string]any
	need := 2
	for sc.Scan() && need > 0 {
		var obj map[string]any
		if err := json.Unmarshal(sc.Bytes(), &obj); err != nil {
			t.Fatalf("行不是合法 JSON: %v", err)
		}
		if _, ok := obj["schema"]; ok && event == nil {
			event = obj
			continue
		}
		if obj["record"] == "histogram" && artifact == nil {
			artifact = obj
		}
		need--
	}
	if event == nil || artifact == nil {
		t.Fatalf("应各有一条事件与产物行: event=%v artifact=%v", event, artifact)
	}
	if event["value"].(float64) != 16 {
		t.Fatalf("批次事件 value 应为 p99 桶上界 16，got %v", event["value"])
	}
	if event["artifact_ref"] != artifact["artifact_ref"] {
		t.Fatalf("事件与产物的 artifact_ref 不配对: %v vs %v", event["artifact_ref"], artifact["artifact_ref"])
	}
	hist, ok := artifact["histogram"].(map[string]any)
	if !ok {
		t.Fatalf("产物缺少 histogram: %v", artifact)
	}
	hb, _ := json.Marshal(hist)
	if err := bpfevent.ValidateHistogram(hb); err != nil {
		t.Fatalf("产物直方图未通过校验: %v", err)
	}
	if artifact["iops"] != float64(10) {
		t.Fatalf("extra 字段未合入产物: %v", artifact)
	}

	// 空直方图：不发射任何行，也不报错。
	var empty bytes.Buffer
	em2 := New(&empty, "", "")
	if err := em2.EmitHistogramBatch("sched.runqlat", []byte(`{"buckets":[]}`), bpfevent.EventOptions{}, nil); err != nil {
		t.Fatalf("空直方图不应报错: %v", err)
	}
	if strings.TrimSpace(empty.String()) != "" {
		t.Fatalf("空直方图不应发射任何行: %q", empty.String())
	}

	// 非法直方图（桶缺 le）：返回错误且不落线。
	var bad bytes.Buffer
	em3 := New(&bad, "", "")
	if err := em3.EmitHistogramBatch("blockio.latency", []byte(`{"buckets":[{"count":1}]}`), bpfevent.EventOptions{}, nil); err == nil {
		t.Fatal("非法桶应报错")
	}
	if strings.TrimSpace(bad.String()) != "" {
		t.Fatalf("非法直方图不应发射任何行: %q", bad.String())
	}
}

// TestEmitSensorRecordShape 校验本地记录带 record 字段且单行。
func TestEmitSensorRecordShape(t *testing.T) {
	var buf bytes.Buffer
	em := New(&buf, "", "")
	if err := em.EmitSensorRecord("probe.status", map[string]any{
		"probe": "sched", "phase": "closed",
	}); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(buf.String())
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		t.Fatalf("本地记录不是合法 JSON: %v", err)
	}
	if obj["record"] != "probe.status" || obj["probe"] != "sched" || obj["phase"] != "closed" {
		t.Fatalf("记录字段缺失: %v", obj)
	}
	if strings.Contains(line, "\n") {
		t.Fatal("记录应为单行")
	}
}

// TestEventOptionsOverride 校验 opts 内 source/resource_id 覆盖默认值。
func TestEventOptionsOverride(t *testing.T) {
	var buf bytes.Buffer
	em := New(&buf, "default-src", "default-node")
	if err := em.EmitEvent("memory.oom", 1, bpfevent.EventOptions{
		Source:     "other-src",
		ResourceID: "other-node",
		Labels:     map[string]any{"pid": 4242, "comm": "oom-killer"},
	}); err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(buf.Bytes(), &obj); err != nil {
		t.Fatal(err)
	}
	if obj["source"] != "other-src" || obj["resource_id"] != "other-node" {
		t.Fatalf("覆盖未生效: %v", obj)
	}
	// 与黄金向量 memory_oom_ok 同构的标签场景必须通过同一校验器。
	if err := bpfevent.ValidateEvent(buf.Bytes()); err != nil {
		t.Fatalf("memory.oom 事件未通过校验: %v", err)
	}
}
