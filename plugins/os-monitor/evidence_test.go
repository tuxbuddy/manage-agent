package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cgroup"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"google.golang.org/protobuf/proto"
)

// assertEvidenceContract 对每条记录执行证据契约校验 + 共享 bpf-event 校验
// （发射前把关的同一套规则），并断言基础字段齐全（与 disk-health 同口径）。
func assertEvidenceContract(t *testing.T, records []Evidence, resourceID string) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range records {
		if err := e.validate(); err != nil {
			t.Fatalf("evidence %s 不符合契约: %v", e.EvidenceID, err)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("marshal evidence %s: %v", e.EvidenceID, err)
		}
		if err := bpfevent.ValidateEvent(raw); err != nil {
			t.Fatalf("evidence %s 不符合 bpf-event/v1: %v", e.EvidenceID, err)
		}
		if e.ResourceID != resourceID {
			t.Fatalf("resource_id = %q, want %q", e.ResourceID, resourceID)
		}
		if seen[e.EvidenceID] {
			t.Fatalf("evidence_id 重复: %q", e.EvidenceID)
		}
		seen[e.EvidenceID] = true
		if _, err := time.Parse(time.RFC3339, e.ObservedAt); err != nil {
			t.Fatalf("observed_at = %q: %v", e.ObservedAt, err)
		}
	}
}

// sampleThrottleResult 构造一轮有节流的采集结论（判据1：cgroup/container
// 维度与 rate 齐备）。
func sampleThrottleResult() cgroup.Result {
	const cid = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	return cgroup.Result{
		Available: true, Scanned: 4,
		Groups: []cgroup.Group{
			{
				Path: "/kubepods/burstable/pod1/" + cid, Version: "v2", ContainerID: cid,
				DeltaPeriods: 100, DeltaThrottled: 35, DeltaThrottledUS: 12000,
				RatePercent: 35.0,
			},
			{
				Path: "/system.slice/worker.service", Version: "v2",
				DeltaPeriods: 120, DeltaThrottled: 12, DeltaThrottledUS: 3000,
				RatePercent: 10.0,
			},
		},
	}
}

// TestBuildThrottleEvidenceValid：节流组 → valid 证据，value=rate、
// unit=percent、labels 带 cgroup/container/增量维度，过双契约校验。
func TestBuildThrottleEvidenceValid(t *testing.T) {
	records := buildThrottleEvidence(sampleThrottleResult(), "res_node_a", time.Minute, time.Now())
	if len(records) != 2 {
		t.Fatalf("记录数 = %d, want 2", len(records))
	}
	assertEvidenceContract(t, records, "res_node_a")

	first := records[0]
	if first.Kind != KindCPUThrottling || first.Unit != evidenceUnit {
		t.Fatalf("kind/unit = %s/%s", first.Kind, first.Unit)
	}
	if first.Quality != QualityValid || first.Reason != "" {
		t.Fatalf("quality/reason = %s/%q", first.Quality, first.Reason)
	}
	if first.Value == nil || *first.Value != 35.0 {
		t.Fatalf("value = %v, want 35", first.Value)
	}
	if first.Window != "1m" {
		t.Fatalf("window = %q, want 1m", first.Window)
	}
	for _, key := range []string{"cgroup", "cgroup_version", "container_id",
		"nr_periods_delta", "nr_throttled_delta", "throttled_usec_delta"} {
		if first.Labels[key] == "" {
			t.Fatalf("labels 缺 %s: %+v", key, first.Labels)
		}
	}
	if first.Labels["cgroup_version"] != "v2" {
		t.Fatalf("cgroup_version = %q", first.Labels["cgroup_version"])
	}
	// 无容器 ID 的组不带 container_id 标签（缺席显式为空，不猜）。
	if records[1].Labels["container_id"] != "" {
		t.Fatalf("无容器路径不应有 container_id: %+v", records[1].Labels)
	}
	if records[1].Labels["cgroup"] != "/system.slice/worker.service" {
		t.Fatalf("cgroup 标签 = %q", records[1].Labels["cgroup"])
	}
}

// TestBuildThrottleEvidenceUnavailable：源不可读 → 单条 unsupported + reason
// （value 占位 0，绝不冒充读数），过双契约校验。
func TestBuildThrottleEvidenceUnavailable(t *testing.T) {
	records := buildThrottleEvidence(cgroup.Result{
		Available: false, Reason: "cgroup 挂载根不可用（v1/v2 均未在 /sys/fs/cgroup 发现）",
	}, "res_node_a", time.Minute, time.Now())
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, want 1", len(records))
	}
	e := records[0]
	assertEvidenceContract(t, records, "res_node_a")
	if e.Quality != QualityUnsupported || e.Reason == "" {
		t.Fatalf("quality/reason = %s/%q", e.Quality, e.Reason)
	}
	if e.Value == nil || *e.Value != 0 {
		t.Fatalf("unsupported value 应为占位 0: %v", e.Value)
	}
	if e.Labels["quality"] != QualityUnsupported || e.Labels["reason"] == "" {
		t.Fatalf("labels 应同步质量标注: %+v", e.Labels)
	}
}

// TestBuildThrottleEvidenceSilent：首跑基线 / 零节流 → 不发帧（无节流
// 不是事件，也不伪造 unsupported）。
func TestBuildThrottleEvidenceSilent(t *testing.T) {
	if got := buildThrottleEvidence(cgroup.Result{Available: true, Baseline: true},
		"res_node_a", time.Minute, time.Now()); len(got) != 0 {
		t.Fatalf("基线轮应为空: %+v", got)
	}
	if got := buildThrottleEvidence(cgroup.Result{Available: true, Scanned: 3},
		"res_node_a", time.Minute, time.Now()); len(got) != 0 {
		t.Fatalf("零节流应为空: %+v", got)
	}
}

// TestBuildThrottleEvidenceBounded：产出条数受 maxEvidenceRecords 硬上限
// （即使采集器侧截断被绕过，证据面也不发超限帧）。
func TestBuildThrottleEvidenceBounded(t *testing.T) {
	res := cgroup.Result{Available: true}
	for i := 0; i < maxEvidenceRecords+64; i++ {
		res.Groups = append(res.Groups, cgroup.Group{
			Path:    "/g" + string(rune('a'+i%26)) + "/" + strings.Repeat("x", i%7),
			Version: "v2", DeltaPeriods: 10, DeltaThrottled: 1, RatePercent: 10,
		})
	}
	records := buildThrottleEvidence(res, "res_node_a", time.Minute, time.Now())
	if len(records) != maxEvidenceRecords {
		t.Fatalf("记录数 = %d, want %d", len(records), maxEvidenceRecords)
	}
	assertEvidenceContract(t, records, "res_node_a")
}

// TestResourceIDFromHostname：主机名 → resource_id 推导（非字母数字→_）。
func TestResourceIDFromHostname(t *testing.T) {
	cases := map[string]string{
		"root@pi-01": "res_root_pi_01",
		"Node-A":     "res_node_a",
		"":           "res_unknown",
		"---":        "res_unknown",
	}
	for in, want := range cases {
		if got := resourceIDFromHostname(in); got != want {
			t.Fatalf("resourceIDFromHostname(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestWindowStr：窗口时长 → 契约 window 形态。
func TestWindowStr(t *testing.T) {
	cases := map[time.Duration]string{
		0:                       "instant",
		60 * time.Second:        "1m",
		45 * time.Second:        "45s",
		1500 * time.Millisecond: "1500ms",
	}
	for in, want := range cases {
		if got := windowStr(in); got != want {
			t.Fatalf("windowStr(%v) = %q, want %q", in, got, want)
		}
	}
}

// ---- 下游帧通路（伪 agent 数据通道）----

// readAgentFrame 读一帧：[64 字节插件名][4 字节大端长度][数据]。
func readAgentFrame(c net.Conn) (string, []byte, error) {
	head := make([]byte, sdk.PluginNameLen+4)
	if _, err := io.ReadFull(c, head); err != nil {
		return "", nil, err
	}
	name := strings.TrimRight(string(head[:sdk.PluginNameLen]), "\x00")
	msgLen := binary.BigEndian.Uint32(head[sdk.PluginNameLen:])
	if msgLen == 0 || msgLen > sdk.MaxDataLen {
		return "", nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, msgLen)
	if _, err := io.ReadFull(c, body); err != nil {
		return "", nil, err
	}
	return name, body, nil
}

// writeAgentFrame 按同一帧格式写出（握手响应）。
func writeAgentFrame(c net.Conn, name string, payload []byte) error {
	buf := make([]byte, sdk.PluginNameLen+4+len(payload))
	copy(buf[:sdk.PluginNameLen], name)
	binary.BigEndian.PutUint32(buf[sdk.PluginNameLen:], uint32(len(payload)))
	copy(buf[sdk.PluginNameLen+4:], payload)
	_, err := c.Write(buf)
	return err
}

// serveFakeAgent 起一个伪 manage-agent unix socket：应答握手、转发数据帧。
func serveFakeAgent(t *testing.T, sock string, got chan<- []byte) (stop func()) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					name, body, err := readAgentFrame(c)
					if err != nil {
						return
					}
					if name == sdk.HandshakeMarker {
						resp, err := json.Marshal(sdk.HandshakeResponse{
							OK:                true,
							NegotiatedVersion: sdk.SDKVersion,
							MinSupported:      sdk.MinSupportedSDKVersion,
							MaxSupported:      sdk.MaxSupportedSDKVersion,
						})
						if err != nil {
							return
						}
						if err := writeAgentFrame(c, sdk.HandshakeMarker, resp); err != nil {
							return
						}
						continue
					}
					got <- body
				}
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		<-done
	}
}

// recvFrame 等待一帧下游载荷（5s 超时）。
func recvFrame(t *testing.T, got <-chan []byte) []byte {
	t.Helper()
	select {
	case body := <-got:
		return body
	case <-time.After(5 * time.Second):
		t.Fatal("下游未收到证据帧")
		return nil
	}
}

// decodeEvidenceFrame 解 zlib(PluginData) → 校验 data_type=42 → 解出证据记录。
func decodeEvidenceFrame(t *testing.T, frame []byte) []Evidence {
	t.Helper()
	zr, err := zlib.NewReader(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("zlib: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("zlib read: %v", err)
	}
	var pd agent.PluginData
	if err := proto.Unmarshal(raw, &pd); err != nil {
		t.Fatalf("unmarshal PluginData: %v", err)
	}
	if pd.GetDataType() != agent.DataType(evidenceDataType) {
		t.Fatalf("data_type = %d, want %d", pd.GetDataType(), evidenceDataType)
	}
	if pd.GetName() != PluginName {
		t.Fatalf("plugin name = %q, want %q", pd.GetName(), PluginName)
	}
	if len(pd.GetData()) == 0 {
		t.Fatal("PluginData 无载荷")
	}
	var records []Evidence
	if err := json.Unmarshal(pd.GetData()[0], &records); err != nil {
		t.Fatalf("unmarshal records: %v", err)
	}
	return records
}

// TestPushEvidenceE2E：证据 → data_type=42 帧 → 伪 agent 收帧 → 解包 →
// 按 resource_id 查回（判据2 的查询语义在节点侧的对应面）。
func TestPushEvidenceE2E(t *testing.T) {
	sock := filepath.Join("/tmp", "os-monitor-evidence-"+strings.ReplaceAll(t.Name(), "/", "_")+
		"-"+time.Now().Format("150405.000000000")+".sock")
	_ = os.Remove(sock)
	defer func() { _ = os.Remove(sock) }()
	origPath := sdk.SocketPath
	sdk.SocketPath = sock
	defer func() { sdk.SocketPath = origPath }()

	got := make(chan []byte, 4)
	stop := serveFakeAgent(t, sock, got)
	defer stop()

	records := buildThrottleEvidence(sampleThrottleResult(), "res_node_a", time.Minute, time.Now())
	if err := pushEvidence(PluginName, PluginVersion, records); err != nil {
		t.Fatalf("push evidence: %v", err)
	}
	frame := recvFrame(t, got)
	got2 := decodeEvidenceFrame(t, frame)
	if len(got2) != len(records) {
		t.Fatalf("下游收到 %d 条, want %d", len(got2), len(records))
	}
	// 按 resource_id 查回（判据2 语义）。
	queried := make([]Evidence, 0, len(got2))
	for _, e := range got2 {
		if e.ResourceID == "res_node_a" {
			queried = append(queried, e)
		}
	}
	if len(queried) == 0 {
		t.Fatal("按 resource_id 查回为空")
	}
	assertEvidenceContract(t, queried, "res_node_a")

	// unsupported 源证据同样可达下游。
	evU := buildThrottleEvidence(cgroup.Result{Available: false, Reason: "cgroup 挂载根不可用"},
		"res_node_a", time.Minute, time.Now())
	if err := pushEvidence(PluginName, PluginVersion, evU); err != nil {
		t.Fatalf("push unsupported evidence: %v", err)
	}
	recordsU := decodeEvidenceFrame(t, recvFrame(t, got))
	if len(recordsU) != 1 || recordsU[0].Quality != QualityUnsupported || recordsU[0].Reason == "" {
		t.Fatalf("unsupported 帧不符: %+v", recordsU)
	}
}

// TestPushEvidenceNilAndInvalid：空列表不发帧；坏记录整轮拒绝（宁缺毋滥）。
func TestPushEvidenceNilAndInvalid(t *testing.T) {
	if err := pushEvidence(PluginName, PluginVersion, nil); err != nil {
		t.Fatalf("空列表应为 nil: %v", err)
	}
	bad := []Evidence{{
		EvidenceID: "not-ev", ResourceID: "res_x", Source: evidenceSource,
		Kind: KindCPUThrottling, ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Quality: QualityValid, Schema: evidenceSchema,
	}}
	if err := pushEvidence(PluginName, PluginVersion, bad); err == nil {
		t.Fatal("坏 evidence_id 应被拒绝")
	}
	// kind 不在共享表 → bpf-event 校验拒绝（双仓 kind 表同步的回归锚点）。
	zero := 0.0
	unknownKind := []Evidence{{
		EvidenceID: "ev_1", ResourceID: "res_x", Source: evidenceSource,
		Kind: "cpu.unknown_kind", ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Value: &zero, Unit: evidenceUnit,
		Quality: QualityValid, Schema: evidenceSchema,
	}}
	if err := pushEvidence(PluginName, PluginVersion, unknownKind); err == nil ||
		!strings.Contains(err.Error(), "unknown_kind") {
		t.Fatalf("未知 kind 应按 unknown_kind 拒绝: %v", err)
	}
}
