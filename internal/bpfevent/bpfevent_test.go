package bpfevent

import (
	_ "embed"
	"encoding/json"
	"testing"
)

//go:embed testdata/bpf-event-vectors.json
var vectorsJSON []byte

type eventCase struct {
	Name      string          `json:"name"`
	Expect    string          `json:"expect"`
	ErrorCode string          `json:"error_code"`
	Event     json.RawMessage `json:"event"`
}

type histogramCase struct {
	Name      string          `json:"name"`
	Expect    string          `json:"expect"`
	ErrorCode string          `json:"error_code"`
	Histogram json.RawMessage `json:"histogram"`
}

type histogramBatch struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Unit        string          `json:"unit"`
	ObservedAt  string          `json:"observed_at"`
	ArtifactRef string          `json:"artifact_ref"`
	ExpectValue float64         `json:"expect_value"`
	Histogram   json.RawMessage `json:"histogram"`
}

type vectors struct {
	Kinds           []EventKind      `json:"kinds"`
	EventCases      []eventCase      `json:"event_cases"`
	HistogramCases  []histogramCase  `json:"histogram_cases"`
	HistogramBatchs []histogramBatch `json:"histogram_batches"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	var v vectors
	if err := json.Unmarshal(vectorsJSON, &v); err != nil {
		t.Fatalf("向量文件不是合法 JSON：%v", err)
	}
	return v
}

// TestKindTableMatchesSharedVectors 保证本仓 kind 表与共享向量逐项一致。
func TestKindTableMatchesSharedVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Kinds) != len(EventKinds) {
		t.Fatalf("kind 数量不一致：向量 %d，代码 %d", len(v.Kinds), len(EventKinds))
	}
	for i, k := range EventKinds {
		if v.Kinds[i].Kind != k.Kind || v.Kinds[i].Unit != k.Unit {
			t.Fatalf("第 %d 个 kind 不一致：向量 %+v，代码 %+v", i, v.Kinds[i], k)
		}
	}
}

// TestEventCasesFollowContract 跑全部正向/反向事件用例，错误码必须逐字一致。
func TestEventCasesFollowContract(t *testing.T) {
	v := loadVectors(t)
	if len(v.EventCases) == 0 {
		t.Fatal("事件用例不能为空")
	}
	for _, c := range v.EventCases {
		err := ValidateEvent(c.Event)
		switch c.Expect {
		case "valid":
			if err != nil {
				t.Fatalf("%s 应通过校验，实际失败：%v", c.Name, err)
			}
		case "invalid":
			if err == nil {
				t.Fatalf("%s 应被拒绝，实际通过", c.Name)
			}
			e, ok := err.(*Error)
			if !ok {
				t.Fatalf("%s 错误类型不对：%T", c.Name, err)
			}
			if e.Code != c.ErrorCode {
				t.Fatalf("%s 错误码不一致：期望 %s，实际 %s", c.Name, c.ErrorCode, e.Code)
			}
		default:
			t.Fatalf("%s 的 expect 取值非法：%s", c.Name, c.Expect)
		}
	}
}

// TestHistogramCasesFollowContract 跑直方图用例（桶定义共享）。
func TestHistogramCasesFollowContract(t *testing.T) {
	v := loadVectors(t)
	if len(v.HistogramCases) == 0 {
		t.Fatal("直方图用例不能为空")
	}
	for _, c := range v.HistogramCases {
		err := ValidateHistogram(c.Histogram)
		switch c.Expect {
		case "valid":
			if err != nil {
				t.Fatalf("%s 应通过校验，实际失败：%v", c.Name, err)
			}
		case "invalid":
			if err == nil {
				t.Fatalf("%s 应被拒绝，实际通过", c.Name)
			}
			e, ok := err.(*Error)
			if !ok {
				t.Fatalf("%s 错误类型不对：%T", c.Name, err)
			}
			if e.Code != c.ErrorCode {
				t.Fatalf("%s 错误码不一致：期望 %s，实际 %s", c.Name, c.ErrorCode, e.Code)
			}
		default:
			t.Fatalf("%s 的 expect 取值非法：%s", c.Name, c.Expect)
		}
	}
}

// TestHistogramBatchConstructionIsConsistent 验证批次构造口径与共享样本一致。
func TestHistogramBatchConstructionIsConsistent(t *testing.T) {
	v := loadVectors(t)
	if len(v.HistogramBatchs) == 0 {
		t.Fatal("直方图批次样本不能为空")
	}
	for _, b := range v.HistogramBatchs {
		event, err := HistogramBatchEvent(b.Histogram, b.Kind, b.ObservedAt, b.ArtifactRef)
		if err != nil {
			t.Fatalf("%s 批次事件构造失败：%v", b.Name, err)
		}
		value, ok := event["value"].(float64)
		if !ok {
			t.Fatalf("%s 的 value 不是数值", b.Name)
		}
		if value != b.ExpectValue {
			t.Fatalf("%s 的代表分位不一致：期望 %v，实际 %v", b.Name, b.ExpectValue, value)
		}
		if event["artifact_ref"] != b.ArtifactRef {
			t.Fatalf("%s 的 artifact_ref 不一致", b.Name)
		}
		if event["unit"] != b.Unit {
			t.Fatalf("%s 的 unit 不一致", b.Name)
		}
		if err := ValidateEventMap(event); err != nil {
			t.Fatalf("%s 批次事件必须符合契约：%v", b.Name, err)
		}
	}
}

// TestNewEventFillsIdentity 验证统一构造器自动补齐 schema / observed_at / 身份字段。
func TestNewEventFillsIdentity(t *testing.T) {
	event, err := NewEvent("sched.runqlat", 1234, "2026-12-12T00:00:00Z", EventOptions{
		Source:      DefaultSource,
		ResourceID:  "res_node_01",
		ArtifactRef: "artifact_hist_001",
		Labels:      map[string]any{"pid": 42},
	})
	if err != nil {
		t.Fatalf("构造事件失败：%v", err)
	}
	if event["schema"] != SchemaID {
		t.Fatalf("schema 不对：%v", event["schema"])
	}
	if event["kind"] != "sched.runqlat" {
		t.Fatalf("kind 不对：%v", event["kind"])
	}
	if event["unit"] != "nanoseconds" {
		t.Fatalf("unit 不对：%v", event["unit"])
	}
	if event["source"] != DefaultSource {
		t.Fatalf("source 不对：%v", event["source"])
	}
	if event["resource_id"] != "res_node_01" {
		t.Fatalf("resource_id 不对：%v", event["resource_id"])
	}
	if event["observed_at"] != "2026-12-12T00:00:00Z" {
		t.Fatalf("observed_at 不对：%v", event["observed_at"])
	}
	if err := ValidateEventMap(event); err != nil {
		t.Fatalf("构造出的事件必须通过校验：%v", err)
	}
}

// TestNewEventRejectsBadInput 验证构造器对非法 kind / 时间戳直接拒绝。
func TestNewEventRejectsBadInput(t *testing.T) {
	if _, err := NewEvent("sched.unknown", 1, "2026-12-12T00:00:00Z", EventOptions{}); err == nil {
		t.Fatal("未知 kind 应被拒绝")
	} else if e, ok := err.(*Error); !ok || e.Code != "unknown_kind" {
		t.Fatalf("错误码不对：%v", err)
	}
	if _, err := NewEvent("sched.runqlat", 1, "2026-12-12 00:00:00", EventOptions{}); err == nil {
		t.Fatal("非法时间戳应被拒绝")
	} else if e, ok := err.(*Error); !ok || e.Code != "bad_observed_at" {
		t.Fatalf("错误码不对：%v", err)
	}
}

// TestEdgeSemanticsMatchRust 钉住与 Rust 侧同口径的两条边界语义：
//
//   - observed_at 早于 1970 纪元必须被拒（证据以纪元秒承载，负纪元秒无意义）；
//   - 累计计数按无符号 64 位解析，超过 i64::MAX 仍是合法桶。
//
// 这两条在共享黄金向量里也有对应用例（observed_at_before_epoch_rejected /
// hist_count_u64_max），此处再直接钉一次，避免向量被误改后静默失去覆盖。
func TestEdgeSemanticsMatchRust(t *testing.T) {
	preEpoch := []byte(`{"schema":"bpf-event/v1","kind":"sched.runqlat","observed_at":"1969-12-31T23:59:59Z","value":1,"unit":"nanoseconds"}`)
	err := ValidateEvent(preEpoch)
	if err == nil {
		t.Fatal("早于 1970 纪元的时间戳应被拒绝")
	}
	e, ok := err.(*Error)
	if !ok || e.Code != "bad_observed_at" {
		t.Fatalf("错误码不对：%v", err)
	}
	atEpoch := []byte(`{"schema":"bpf-event/v1","kind":"sched.runqlat","observed_at":"1970-01-01T00:00:00Z","value":1,"unit":"nanoseconds"}`)
	if err := ValidateEvent(atEpoch); err != nil {
		t.Fatalf("纪元起点应通过校验：%v", err)
	}
	hist := []byte(`{"buckets":[{"le":10,"count":18446744073709551615}]}`)
	if err := ValidateHistogram(hist); err != nil {
		t.Fatalf("u64 上界的累计计数应合法：%v", err)
	}
}

// TestNewEventNowUsesUTCSeconds 验证当前时间构造走 RFC3339 UTC 秒精度。
func TestNewEventNowUsesUTCSeconds(t *testing.T) {
	event, err := NewEventNow("net.tcp_retrans", 3, EventOptions{})
	if err != nil {
		t.Fatalf("构造事件失败：%v", err)
	}
	observed, ok := event["observed_at"].(string)
	if !ok {
		t.Fatalf("observed_at 不是字符串：%v", event["observed_at"])
	}
	if !validRFC3339UTC(observed) {
		t.Fatalf("observed_at 不是 RFC3339 UTC 秒精度：%s", observed)
	}
}
