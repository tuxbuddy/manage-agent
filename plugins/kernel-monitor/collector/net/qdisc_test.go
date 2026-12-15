package net

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

func nlAttr(typ uint16, payload []byte) []byte {
	b := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:4], typ)
	copy(b[4:], payload)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func concatAttrs(attrs ...[]byte) []byte {
	var out []byte
	for _, a := range attrs {
		out = append(out, a...)
	}
	return out
}

func qdiscMessage(ifindex int, parent uint32, attrs []byte) []byte {
	msg := make([]byte, tcMessageLen)
	binary.LittleEndian.PutUint32(msg[4:8], uint32(ifindex))
	binary.LittleEndian.PutUint32(msg[12:16], parent)
	return append(msg, attrs...)
}

func basicStats(bytes uint64, packets uint32) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint64(b[0:8], bytes)
	binary.LittleEndian.PutUint32(b[8:12], packets)
	return b
}

func queueStats(qlen, backlog, drops, requeues, overlimits uint32) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:4], qlen)
	binary.LittleEndian.PutUint32(b[4:8], backlog)
	binary.LittleEndian.PutUint32(b[8:12], drops)
	binary.LittleEndian.PutUint32(b[12:16], requeues)
	binary.LittleEndian.PutUint32(b[16:20], overlimits)
	return b
}

func legacyStats(bytes uint64, packets, drops, overlimits, qlen, backlog uint32) []byte {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint64(b[0:8], bytes)
	binary.LittleEndian.PutUint32(b[8:12], packets)
	binary.LittleEndian.PutUint32(b[12:16], drops)
	binary.LittleEndian.PutUint32(b[16:20], overlimits)
	binary.LittleEndian.PutUint32(b[28:32], qlen)
	binary.LittleEndian.PutUint32(b[32:36], backlog)
	return b
}

// TestDecodeQdiscMessageStats2：TCA_STATS2 basic+pkt64+queue 全字段解码
// （对齐 huatuo netdev_qdisc 口径），root parent 识别。
func TestDecodeQdiscMessageStats2(t *testing.T) {
	stats2 := concatAttrs(
		nlAttr(tcaStatsBasic, basicStats(1024, 767358010)),
		nlAttr(tcaStatsPkt64, func() []byte {
			b := make([]byte, 8)
			binary.LittleEndian.PutUint64(b, 9357292602)
			return b
		}()),
		nlAttr(tcaStatsQueue, queueStats(1, 2, 3, 4, 5)),
	)
	msg := qdiscMessage(1, math.MaxUint32, concatAttrs(
		nlAttr(tcaKind, []byte("mq\x00")),
		nlAttr(tcaStats2, stats2),
	))
	got, err := decodeQdiscMessage(msg, map[int]string{1: "eth0"})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := QdiscStats{
		Netdev: "eth0", Kind: "mq", Parent: math.MaxUint32,
		Bytes: 1024, Packets: 9357292602,
		Drops: 3, Requeues: 4, Overlimits: 5,
		QueueLength: 1, BacklogBytes: 2,
	}
	if got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
	if !got.IsRoot() {
		t.Fatal("parent=TC_H_ROOT must be root")
	}
}

// TestDecodeQdiscMessageBasicPacketsFallback：无 TCA_STATS_PKT64 时用
// basic 里的 32 位 packets；非 root parent 识别为 false。
func TestDecodeQdiscMessageBasicPacketsFallback(t *testing.T) {
	stats2 := concatAttrs(nlAttr(tcaStatsBasic, basicStats(100, 200)))
	msg := qdiscMessage(2, 0, concatAttrs(
		nlAttr(tcaKind, []byte("fq_codel\x00")),
		nlAttr(tcaStats2, stats2),
	))
	got, err := decodeQdiscMessage(msg, map[int]string{2: "ens3"})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Packets != 200 || got.Netdev != "ens3" || got.IsRoot() {
		t.Fatalf("stats = %+v", got)
	}
}

// TestDecodeQdiscMessageLegacyStats：旧内核 TCA_STATS（36 字节）回退。
func TestDecodeQdiscMessageLegacyStats(t *testing.T) {
	msg := qdiscMessage(1, 0, concatAttrs(
		nlAttr(tcaKind, []byte("fq_codel\x00")),
		nlAttr(tcaStats, legacyStats(1<<32+2, 3, 4, 5, 6, 7)),
	))
	got, err := decodeQdiscMessage(msg, map[int]string{1: "eth0"})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	want := QdiscStats{
		Netdev: "eth0", Kind: "fq_codel", Parent: 0,
		Bytes: 1<<32 + 2, Packets: 3, Drops: 4,
		Overlimits: 5, QueueLength: 6, BacklogBytes: 7,
	}
	if got != want {
		t.Fatalf("legacy stats = %+v, want %+v", got, want)
	}
}

// TestDecodeQdiscMessagePrefersStats2：TCA_STATS 与 TCA_STATS2 并存时取 stats2。
func TestDecodeQdiscMessagePrefersStats2(t *testing.T) {
	stats2 := concatAttrs(nlAttr(tcaStatsBasic, basicStats(10, 20)))
	msg := qdiscMessage(1, math.MaxUint32, concatAttrs(
		nlAttr(tcaKind, []byte("fq\x00")),
		nlAttr(tcaStats, legacyStats(1, 2, 3, 4, 5, 6)),
		nlAttr(tcaStats2, stats2),
	))
	got, err := decodeQdiscMessage(msg, map[int]string{1: "eth0"})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Bytes != 10 || got.Packets != 20 || got.Drops != 0 {
		t.Fatalf("stats2 must win: %+v", got)
	}
}

// TestDecodeQdiscMessageErrors：截断消息/属性/嵌套统计长度错误显式返回。
func TestDecodeQdiscMessageErrors(t *testing.T) {
	if _, err := decodeQdiscMessage(make([]byte, 10), nil); err == nil {
		t.Fatal("short tcmsg must error")
	}
	badAttr := []byte{1, 0, 0, 0} // nla_len=1 < header
	if _, err := decodeQdiscMessage(qdiscMessage(1, 0, badAttr), nil); err == nil {
		t.Fatal("short attr must error")
	}
	shortBasic := nlAttr(tcaStats2, nlAttr(tcaStatsBasic, make([]byte, 4)))
	if _, err := decodeQdiscMessage(qdiscMessage(1, 0, shortBasic), nil); err == nil {
		t.Fatal("short basic stats must error")
	}
}

// TestBuildQdiscMetrics_RootOnlySkipsNoqueue：仅根 qdisc、跳过 noqueue；
// 产出 7 指标且 device/kind 标签有界。
func TestBuildQdiscMetrics_RootOnlySkipsNoqueue(t *testing.T) {
	stats := []QdiscStats{
		{Netdev: "eth0", Kind: "fq_codel", Parent: math.MaxUint32,
			Bytes: 1000, Packets: 20, Drops: 3, Requeues: 4,
			Overlimits: 5, QueueLength: 6, BacklogBytes: 7},
		{Netdev: "eth0", Kind: "mq", Parent: 1},                 // 非根
		{Netdev: "lo", Kind: "noqueue", Parent: math.MaxUint32}, // noqueue 跳过
	}
	got := BuildQdiscMetrics(stats, 99)
	if len(got) != 7 {
		t.Fatalf("got %d metrics, want 7", len(got))
	}
	want := map[string]float64{
		MetricQdiscBytesTotal:         1000,
		MetricQdiscPacketsTotal:       20,
		MetricQdiscDropsTotal:         3,
		MetricQdiscRequeuesTotal:      4,
		MetricQdiscOverlimitsTotal:    5,
		MetricQdiscCurrentQueueLength: 6,
		MetricQdiscBacklog:            7,
	}
	for _, m := range got {
		if m.Tags["device"] != "eth0" || m.Tags["kind"] != "fq_codel" {
			t.Errorf("tags wrong: %+v", m.Tags)
		}
		if m.TsNs != 99 {
			t.Errorf("TsNs = %d", m.TsNs)
		}
		if v, ok := want[m.Name]; !ok || *m.NumValue != v {
			t.Errorf("metric %s = %v, want %v", m.Name, m.NumValue, v)
		}
	}
}

// TestQdiscTask_ReadErrorUnsupported：rtnetlink 读取失败 → unsupported 错误。
func TestQdiscTask_ReadErrorUnsupported(t *testing.T) {
	task := NewQdiscTask(&config.AppConfig{})
	task.Read = func() ([]QdiscStats, error) { return nil, errors.New("netlink unavailable") }
	if _, err := task.DoCollect(time.Now()); err == nil {
		t.Fatal("expected error when Read fails")
	}
	// Read 成功但只有 noqueue/非根 → 不报错、不产出。
	task.Read = func() ([]QdiscStats, error) {
		return []QdiscStats{{Netdev: "lo", Kind: "noqueue", Parent: math.MaxUint32}}, nil
	}
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("noqueue-only should not error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("noqueue-only should emit nothing, got %d", len(got))
	}
}
