package kernel

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// zoneinfoFixtureLine 把白名单字段名还原为 zoneinfo 行形态（pages_free 在
// 文件里写作 "pages free"）。
func zoneinfoFixtureLine(field string, value int) string {
	name := strings.ReplaceAll(field, "pages_free", "pages free")
	return "        " + name + "  " + strconv.Itoa(value) + "\n"
}

// fixtureNumaDirs 生成 NUMA 夹具：node0/node1 两节点 meminfo（node1 缺
// MemFree 字段模拟字段缺席）+ zoneinfo 两节点三个 zone（DMA/DMA32/Normal）。
func fixtureNumaDirs(t *testing.T) (nodeDir, zoneinfoPath string) {
	t.Helper()
	nodeDir = t.TempDir()
	write := func(name, content string) {
		path := filepath.Join(nodeDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	var mem0, mem1 strings.Builder
	for i, f := range DefaultNumaMeminfoFields {
		mem0.WriteString("Node 0 " + f + ":  " + strconv.Itoa(1000+i) + " kB\n")
	}
	for i, f := range DefaultNumaMeminfoFields {
		if f == "MemFree" {
			continue // node1 缺 MemFree：字段缺席不伪造
		}
		mem1.WriteString("Node 1 " + f + ":  " + strconv.Itoa(2000+i) + " kB\n")
	}
	write("node0/meminfo", mem0.String())
	write("node1/meminfo", mem1.String())

	zoneinfoPath = filepath.Join(t.TempDir(), "zoneinfo")
	var z strings.Builder
	z.WriteString("Node 0, zone      DMA\n")
	for i, f := range DefaultZoneinfoFields {
		z.WriteString(zoneinfoFixtureLine(f, 10+i))
	}
	z.WriteString("        protection: (0 , 0 )\n")
	z.WriteString("Node 0, zone      DMA32\n")
	z.WriteString("        min  1286\n")
	for _, f := range DefaultZoneinfoFields[1:] { // DMA32 缺 pages_free：缺席不伪造
		if f == "min" {
			continue // min 已显式写为 1286，避免重复样本
		}
		z.WriteString(zoneinfoFixtureLine(f, 50))
	}
	z.WriteString("Node 1, zone      Normal\n")
	for i, f := range DefaultZoneinfoFields {
		z.WriteString(zoneinfoFixtureLine(f, 70+i))
	}
	if err := os.WriteFile(zoneinfoPath, []byte(z.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return nodeDir, zoneinfoPath
}

func newNumaTaskAt(nodeDir, zoneinfoPath string) *NumaTask {
	cfg := &config.AppConfig{}
	cfg.Numa.Enabled = true
	cfg.Numa.Interval = 10
	task := NewNumaTask(cfg)
	task.SysNodeDir = nodeDir
	task.ProcZoneinfoPath = zoneinfoPath
	return task
}

func TestNumaCollect(t *testing.T) {
	nodeDir, zoneinfoPath := fixtureNumaDirs(t)
	got, err := newNumaTaskAt(nodeDir, zoneinfoPath).DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byKey := map[string]float64{}
	for _, m := range got {
		if m.NumValue == nil {
			t.Fatalf("%s has no NumValue", m.Name)
		}
		key := m.Name
		if len(m.Tags) > 0 {
			key += "@node=" + m.Tags["node"] + ",zone=" + m.Tags["zone"]
		}
		if _, dup := byKey[key]; dup {
			t.Fatalf("duplicate sample %s", key)
		}
		byKey[key] = *m.NumValue
	}
	// meminfo：node0 全 16 字段 + node1 缺 MemFree = 31 行。
	memCount := 0
	for k := range byKey {
		if strings.Contains(k, "numa.meminfo.") {
			memCount++
		}
	}
	if memCount != len(DefaultNumaMeminfoFields)*2-1 {
		t.Fatalf("meminfo rows = %d, want %d", memCount, len(DefaultNumaMeminfoFields)*2-1)
	}
	if v := byKey["kernel_monitor.numa.meminfo.MemTotal@node=0,zone="]; v != 1000 {
		t.Fatalf("node0 MemTotal = %v, want 1000", v)
	}
	if _, ok := byKey["kernel_monitor.numa.meminfo.MemFree@node=1,zone="]; ok {
		t.Fatalf("node1 MemFree must be absent (not faked to 0)")
	}
	// zoneinfo：DMA(11) + DMA32(缺 pages_free → 10) + Normal(11) = 32 行。
	zoneCount := 0
	for k := range byKey {
		if strings.Contains(k, "zoneinfo.") {
			zoneCount++
		}
	}
	if zoneCount != len(DefaultZoneinfoFields)*3-1 {
		t.Fatalf("zoneinfo rows = %d, want %d", zoneCount, len(DefaultZoneinfoFields)*3-1)
	}
	if v := byKey["kernel_monitor.zoneinfo.pages_free@node=0,zone=DMA"]; v != 10 {
		t.Fatalf("DMA pages_free = %v, want 10", v)
	}
	if _, ok := byKey["kernel_monitor.zoneinfo.pages_free@node=0,zone=DMA32"]; ok {
		t.Fatalf("DMA32 pages_free must be absent")
	}
	if v := byKey["kernel_monitor.zoneinfo.min@node=0,zone=DMA32"]; v != 1286 {
		t.Fatalf("DMA32 min = %v, want 1286", v)
	}
}

func TestNumaUnsupportedNoNodeDir(t *testing.T) {
	task := newNumaTaskAt(filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "zoneinfo"))
	got, err := task.DoCollect(time.Now())
	if err == nil {
		t.Fatalf("expected unsupported error when /sys/devices/system/node missing")
	}
	if got != nil {
		t.Fatalf("error path must yield no metrics, got %v", got)
	}
	if !strings.Contains(err.Error(), "numa unsupported") {
		t.Fatalf("err = %q, want structured unsupported prefix", err.Error())
	}
}

// TestNumaSingleNode 单节点机 node0 照常采（D3-A）。
func TestNumaSingleNode(t *testing.T) {
	nodeDir := t.TempDir()
	var meminfo strings.Builder
	for i, f := range DefaultNumaMeminfoFields {
		meminfo.WriteString("Node 0 " + f + ":  " + strconv.Itoa(100+i) + " kB\n")
	}
	if err := os.MkdirAll(filepath.Join(nodeDir, "node0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "node0", "meminfo"), []byte(meminfo.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	zoneinfo := filepath.Join(t.TempDir(), "zoneinfo")
	var z strings.Builder
	z.WriteString("Node 0, zone      Normal\n")
	for i, f := range DefaultZoneinfoFields {
		z.WriteString(zoneinfoFixtureLine(f, 30+i))
	}
	if err := os.WriteFile(zoneinfo, []byte(z.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := newNumaTaskAt(nodeDir, zoneinfo).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	nodes := map[string]bool{}
	zones := map[string]bool{}
	for _, m := range got {
		if strings.Contains(m.Name, "numa.meminfo.") {
			nodes[m.Tags["node"]] = true
		} else {
			zones[m.Tags["zone"]] = true
		}
	}
	if len(nodes) != 1 || !nodes["0"] {
		t.Fatalf("expected only node0, got %v", nodes)
	}
	if len(zones) != 1 || !zones["Normal"] {
		t.Fatalf("expected only zone Normal, got %v", zones)
	}
}

// TestParseNodeMeminfoOldLayout 旧内核双 Node 前缀行形态兼容。
func TestParseNodeMeminfoOldLayout(t *testing.T) {
	got := ParseNodeMeminfo("Node 0 Node 0 Total: MemTotal:  16332000 kB\nNode 0 MemFree:   234000 kB\n")
	byField := map[string]numaMeminfoSample{}
	for _, s := range got {
		byField[s.Field] = s
	}
	if s := byField["MemTotal"]; s.Node != 0 || s.KB != 16332000 {
		t.Fatalf("old-layout MemTotal parse wrong: %+v", s)
	}
	if s := byField["MemFree"]; s.KB != 234000 {
		t.Fatalf("modern-layout MemFree parse wrong: %+v", s)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 samples, got %d", len(got))
	}
}

// TestParseZoneinfoIgnoresNonNumeric protection 等非数值行被忽略；
// "pages free" 名称段折叠为 pages_free。
func TestParseZoneinfoIgnoresNonNumeric(t *testing.T) {
	got := ParseZoneinfo("Node 0, zone      DMA32\n        min      1286\n        protection: (0 , 1)\n        pages free     397734\n")
	fields := map[string]uint64{}
	for _, s := range got {
		fields[s.Field] = s.Value
	}
	if fields["min"] != 1286 || fields["pages_free"] != 397734 {
		t.Fatalf("parse wrong: %+v", fields)
	}
	if len(got) != 2 {
		t.Fatalf("protection line must be ignored, got %d samples", len(got))
	}
}
