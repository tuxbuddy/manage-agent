package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"google.golang.org/protobuf/proto"
)

// TestE2E_DegradedDiskToDownstream 是端到端命中用例（issue #60 判据 2）：
// 注入劣化样本（testdata 真机版式 fixture）→ 采集命中坏盘预警 → 产出
// Evidence Contract v0 证据 → 经 SDK 数据通道推送 → 伪下游解包后按
// resource_id 查回；并覆盖重分配计数上升的趋势命中与 unsupported 源证据
// 的传输。
func TestE2E_DegradedDiskToDownstream(t *testing.T) {
	ata := readTestdata(t, "smartctl_ata_degraded.out")
	nvme := readTestdata(t, "smartctl_nvme_degraded.out")
	kmsgLog := readTestdata(t, "kmsg_io_error.txt")

	// fixture 采集面：sda（ATA 劣化）+ nvme0n1（NVMe 劣化 + hwmon 95℃ 越界），
	// kmsg 走真实 I/O 错误行，EDAC 走仓内 sysfs fixture。
	blockRoot := t.TempDir()
	for _, d := range []string{"sda", "nvme0n1"} {
		if err := os.MkdirAll(filepath.Join(blockRoot, d), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	statePath := filepath.Join(t.TempDir(), "disk_health.state.json")
	ataOut := ata // 可变：第二轮注入上升样本（趋势命中）
	env := collectEnv{
		blockRoot: blockRoot,
		edacRoot:  filepath.Join("testdata", "edac"),
		hwmonRoot: filepath.Join("testdata", "hwmon-crit"),
		scanKmsg:  func(int64) KmsgScan { return scanKmsgRead(0, kmsgReader(kmsgLog)) },
		uptime:    func() (float64, error) { return 100000, nil },
		smart: &smartCollector{
			smartctl: "smartctl",
			run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if strings.HasSuffix(args[len(args)-1], "nvme0n1") {
					return []byte(nvme), nil
				}
				return []byte(ataOut), nil
			},
		},
	}
	ctx := context.Background()
	const resourceID = "res_e2e_host"

	// ---- 第一轮：劣化样本命中 ----
	res := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	if len(res.Devices) != 2 {
		t.Fatalf("设备数 = %d, want 2", len(res.Devices))
	}
	dev := map[string]DeviceResult{}
	for _, d := range res.Devices {
		dev[d.Dev] = d
	}
	sda := dev["sda"]
	if sda.Level != LevelCritical || !strings.Contains(sda.Reason, "不可修复") {
		t.Fatalf("sda 命中 = %+v", sda)
	}
	if sda.KmsgErrors != 4 {
		t.Fatalf("sda kmsg 归属 = %d, want 4", sda.KmsgErrors)
	}
	nv := dev["nvme0n1"]
	if nv.Level != LevelCritical || !strings.Contains(nv.Reason, "介质错误") {
		t.Fatalf("nvme0n1 命中 = %+v", nv)
	}
	if !strings.Contains(nv.Reason, "温度") {
		t.Fatalf("nvme0n1 应含 hwmon 温度越界抬级: %+v", nv)
	}
	if res.Kmsg.Total != 5 {
		t.Fatalf("kmsg 窗口 = %d, want 5", res.Kmsg.Total)
	}
	if !res.EDAC.Available || len(res.EDAC.MCs) != 2 || res.EDAC.MCs[0].UE != 1 {
		t.Fatalf("EDAC = %+v", res.EDAC)
	}
	if len(res.PlatformRisks) != 0 {
		t.Fatalf("已归属磁盘不应有平台风险: %+v", res.PlatformRisks)
	}

	// ---- 证据产出（第一轮）----
	ev1 := buildEvidence(&res, resourceID, time.Now())
	assertEvidenceContract(t, ev1, resourceID)
	byKind := map[string][]Evidence{}
	for _, e := range ev1 {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	if len(byKind[KindDiskSmart]) < 5 {
		t.Fatalf("disk.smart 记录 = %d, want ≥5: %+v", len(byKind[KindDiskSmart]), byKind[KindDiskSmart])
	}
	if len(byKind[KindBlockioError]) != 2 {
		t.Fatalf("blockio.error 记录 = %d, want 2", len(byKind[KindBlockioError]))
	}
	if len(byKind[KindMemoryEDAC]) != 1 {
		t.Fatalf("memory.edac 记录 = %d, want 1", len(byKind[KindMemoryEDAC]))
	}
	// 关键命中钉住：sda 不可修复扇区 2、sda kmsg 窗口 4、EDAC ue 1。
	if v := findEvidenceValue(t, byKind[KindDiskSmart], map[string]string{
		"dev": "sda", "attr": "offline_uncorrectable",
	}); v != 2 {
		t.Fatalf("sda uncorrectable 命中 = %v, want 2", v)
	}
	if v := findEvidenceValue(t, byKind[KindBlockioError], map[string]string{"dev": "sda"}); v != 4 {
		t.Fatalf("sda kmsg 命中 = %v, want 4", v)
	}
	if v := findEvidenceValue(t, byKind[KindMemoryEDAC], map[string]string{"mc": "mc0"}); v != 1 {
		t.Fatalf("EDAC ue 命中 = %v, want 1", v)
	}

	// ---- 第二轮：重分配计数上升（climbing）趋势命中 ----
	mutated := strings.Replace(ata, "Always       -       103", "Always       -       115", 1)
	if mutated == ata {
		t.Fatal("上升样本注入失败：未匹配到重分配原始值")
	}
	ataOut = mutated
	res2 := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	sda2 := res2.Devices[0]
	if sda2.Dev != "sda" {
		sda2 = res2.Devices[1]
	}
	if sda2.Dev != "sda" || !strings.Contains(sda2.Reason, "重分配扇区较上次上升 12") {
		t.Fatalf("趋势命中 = %+v", sda2)
	}
	ev2 := buildEvidence(&res2, resourceID, time.Now())
	assertEvidenceContract(t, ev2, resourceID)
	if v := findEvidenceValue(t, filterKind(ev2, KindDiskSmart), map[string]string{
		"dev": "sda", "attr": "reallocated_sector_ct",
	}); v != 115 {
		t.Fatalf("上升后重分配命中 = %v, want 115", v)
	}

	// ---- 下游：伪 agent 数据通道收帧 → 解包 → 按 resource_id 查回 ----
	// socket 路径用 /tmp 短路径（macOS TMPDIR 超过 sun_path 上限）。
	sock := filepath.Join("/tmp", fmt.Sprintf("disk-health-e2e-%d.sock", os.Getpid()))
	_ = os.Remove(sock)
	defer func() { _ = os.Remove(sock) }()
	origPath := sdk.SocketPath
	sdk.SocketPath = sock
	defer func() { sdk.SocketPath = origPath }()
	got := make(chan []byte, 4)
	stop := serveFakeAgent(t, sock, got)
	defer stop()

	if err := pushEvidence("disk_health", PluginVersion, ev1); err != nil {
		t.Fatalf("push evidence: %v", err)
	}
	frame := recvFrame(t, got)
	records := decodeEvidenceFrame(t, frame)
	if len(records) != len(ev1) {
		t.Fatalf("下游收到 %d 条, want %d", len(records), len(ev1))
	}
	// 按 resource_id 查回（判据 3 的查询语义）。
	queried := make([]Evidence, 0, len(records))
	for _, e := range records {
		if e.ResourceID == resourceID {
			queried = append(queried, e)
		}
	}
	if len(queried) == 0 {
		t.Fatal("按 resource_id 查回为空")
	}
	assertEvidenceContract(t, queried, resourceID)
	if v := findEvidenceValue(t, filterKind(queried, KindDiskSmart), map[string]string{
		"dev": "sda", "attr": "offline_uncorrectable",
	}); v != 2 {
		t.Fatalf("下游查回的坏盘命中 = %v, want 2", v)
	}

	// ---- unsupported 源证据同样可达下游（quality=unsupported + reason）----
	evU := buildEvidence(&CollectResult{
		Mode: "unsupported", Status: "unsupported",
		Devices: []DeviceResult{{Dev: "sda", Level: LevelUnsupported, SMARTErr: "smartctl 不在 PATH"}},
		Kmsg:    KmsgScan{Available: false, Reason: "open /dev/kmsg: permission denied"},
		EDAC:    EDACResult{Reason: "EDAC sysfs 不存在: /sys/devices/system/edac"},
	}, resourceID, time.Now())
	if err := pushEvidence("disk_health", PluginVersion, evU); err != nil {
		t.Fatalf("push unsupported evidence: %v", err)
	}
	recordsU := decodeEvidenceFrame(t, recvFrame(t, got))
	var unsupported int
	for _, e := range recordsU {
		if e.Quality == QualityUnsupported && e.Reason != "" {
			unsupported++
		}
	}
	if unsupported != len(evU) || unsupported == 0 {
		t.Fatalf("下游 unsupported 记录 = %d/%d", unsupported, len(evU))
	}
}

// findEvidenceValue 在记录里按标签子集定位并返回 value（找不到即 Fatal）。
func findEvidenceValue(t *testing.T, records []Evidence, want map[string]string) float64 {
	t.Helper()
	for _, e := range records {
		match := true
		for k, v := range want {
			if e.Labels[k] != v {
				match = false
				break
			}
		}
		if match {
			if e.Value == nil {
				t.Fatalf("命中记录缺 value: %+v", e)
			}
			return *e.Value
		}
	}
	t.Fatalf("未找到标签 %v 的记录（%d 条）: %+v", want, len(records), records)
	return 0
}

// filterKind 过滤指定 kind 的记录。
func filterKind(records []Evidence, kind string) []Evidence {
	var out []Evidence
	for _, e := range records {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// serveFakeAgent 起一条伪 agent 数据通道：应答 SDK 握手、把数据帧
// （zlib PluginData）交给 got；返回停止函数。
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
							OK:               true,
							NegotiatedVersion: sdk.SDKVersion,
							MinSupported:     sdk.MinSupportedSDKVersion,
							MaxSupported:     sdk.MaxSupportedSDKVersion,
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

// readAgentFrame 读一帧「64 字节名字 + 4 字节大端长度 + 载荷」。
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

// writeAgentFrame 按同一帧格式写出。
func writeAgentFrame(c net.Conn, name string, payload []byte) error {
	buf := make([]byte, sdk.PluginNameLen+4+len(payload))
	copy(buf[:sdk.PluginNameLen], name)
	binary.BigEndian.PutUint32(buf[sdk.PluginNameLen:], uint32(len(payload)))
	copy(buf[sdk.PluginNameLen+4:], payload)
	_, err := c.Write(buf)
	return err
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
	if pd.GetName() != "disk_health" {
		t.Fatalf("plugin name = %q", pd.GetName())
	}
	if len(pd.GetData()) == 0 {
		t.Fatal("PluginData 无载荷")
	}
	var records []Evidence
	if err := json.Unmarshal(pd.GetData()[0], &records); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}
	return records
}
