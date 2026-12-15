package net

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

func rdmaWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestRdmaLink_PortCountersAndLabels：逐端口 counters 原名透传，标签
// device/nodeguid/index/num_ports/port 齐全；index 缺失时回落设备名尾号。
func TestRdmaLink_PortCountersAndLabels(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "mlx5_0")
	rdmaWrite(t, filepath.Join(dev, "node_guid"), "0x248a070300abcd\n")
	// 无 index 文件 → 回落设备名尾号 "0"。
	rdmaWrite(t, filepath.Join(dev, "ports", "1", "counters", "port_rcv_data"), "1000\n")
	rdmaWrite(t, filepath.Join(dev, "ports", "1", "counters", "VL15_dropped"), "2\n")
	rdmaWrite(t, filepath.Join(dev, "ports", "2", "counters", "port_xmit_packets"), "9999999999\n")
	// 额外驱动扩展 counter：原名透传不重命名。
	rdmaWrite(t, filepath.Join(dev, "ports", "2", "counters", "vendor_ext_counter"), "42\n")

	task := NewRdmaLinkTask(&config.AppConfig{})
	task.SysClassInfiniband = root
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d metrics, want 4", len(got))
	}
	byName := map[string]float64{}
	tagsByPort := map[string]map[string]string{}
	for _, m := range got {
		byName[m.Name] = *m.NumValue
		tagsByPort[m.Tags["port"]] = m.Tags
	}
	if byName["kernel_monitor.rdma_link.port_rcv_data"] != 1000 ||
		byName["kernel_monitor.rdma_link.VL15_dropped"] != 2 ||
		byName["kernel_monitor.rdma_link.port_xmit_packets"] != 9999999999 ||
		byName["kernel_monitor.rdma_link.vendor_ext_counter"] != 42 {
		t.Fatalf("counter values/names wrong: %+v", byName)
	}
	for port, want := range map[string]map[string]string{
		"1": {"device": "mlx5_0", "nodeguid": "0x248a070300abcd", "index": "0", "num_ports": "2", "port": "1"},
		"2": {"device": "mlx5_0", "nodeguid": "0x248a070300abcd", "index": "0", "num_ports": "2", "port": "2"},
	} {
		tags := tagsByPort[port]
		for k, v := range want {
			if tags[k] != v {
				t.Errorf("port %s tag %s = %q, want %q", port, k, tags[k], v)
			}
		}
	}
}

// TestRdmaLink_IndexFileAndMultipleDevices：index 文件优先；多设备
// num_ports 各自计数。
func TestRdmaLink_IndexFileAndMultipleDevices(t *testing.T) {
	root := t.TempDir()
	d1 := filepath.Join(root, "mlx5_0")
	rdmaWrite(t, filepath.Join(d1, "node_guid"), "guid0\n")
	rdmaWrite(t, filepath.Join(d1, "index"), "7\n")
	rdmaWrite(t, filepath.Join(d1, "ports", "1", "counters", "symbol_error"), "3\n")
	d2 := filepath.Join(root, "mlx5_1")
	rdmaWrite(t, filepath.Join(d2, "node_guid"), "guid1\n")
	rdmaWrite(t, filepath.Join(d2, "ports", "1", "counters", "symbol_error"), "4\n")
	rdmaWrite(t, filepath.Join(d2, "ports", "2", "counters", "symbol_error"), "5\n")

	task := NewRdmaLinkTask(&config.AppConfig{})
	task.SysClassInfiniband = root
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d metrics, want 3", len(got))
	}
	var seenIdx7, seenIdx1Port2 bool
	for _, m := range got {
		if m.Tags["device"] == "mlx5_0" && m.Tags["index"] == "7" && m.Tags["num_ports"] == "1" {
			seenIdx7 = true
		}
		if m.Tags["device"] == "mlx5_1" && m.Tags["index"] == "1" &&
			m.Tags["num_ports"] == "2" && m.Tags["port"] == "2" && *m.NumValue == 5 {
			seenIdx1Port2 = true
		}
	}
	if !seenIdx7 || !seenIdx1Port2 {
		t.Fatalf("labels/index fallback wrong: %+v", got)
	}
}

// TestRdmaLink_Unsupported：目录缺失/无设备/无任何可读 counter → structured
// unsupported 错误，不伪造 0。
func TestRdmaLink_Unsupported(t *testing.T) {
	task := NewRdmaLinkTask(&config.AppConfig{})
	task.SysClassInfiniband = filepath.Join(t.TempDir(), "missing")
	if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("missing dir err = %v, want unsupported", err)
	}
	task.SysClassInfiniband = t.TempDir()
	if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("empty dir err = %v, want unsupported", err)
	}
	// 有设备但没有 counters 文件。
	root := t.TempDir()
	dev := filepath.Join(root, "mlx5_0")
	if err := os.MkdirAll(filepath.Join(dev, "ports", "1", "counters"), 0o755); err != nil {
		t.Fatal(err)
	}
	rdmaWrite(t, filepath.Join(dev, "node_guid"), "g\n")
	task.SysClassInfiniband = root
	if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("no counters err = %v, want unsupported", err)
	}
}
