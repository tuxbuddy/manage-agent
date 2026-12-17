package disk

import (
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
)

func TestNewDfTask_FieldsFromConfig(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Disk.Usage.Interval = 30
	tk := NewDfTask(cfg)
	if tk.GetName() != "disk_df" {
		t.Errorf("name = %q, want disk_df", tk.GetName())
	}
	if tk.Interval != 30 {
		t.Errorf("interval = %d, want 30", tk.Interval)
	}
}

func TestParseDfOutput_NormalLines(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"/dev/sda1        1000000000  500000000  500000000      50% /",
		"/dev/sda2        2000000000          0 2000000000       0% /home",
	}, "\n")

	const ts int64 = 1_000_000_000
	metrics, err := tk.ParseDfOutput(output, ts)
	if err != nil {
		t.Fatalf("ParseDfOutput error: %v", err)
	}
	if len(metrics) != 2 {
		t.Fatalf("len(metrics) = %d, want 2", len(metrics))
	}

	want := map[string]float64{
		"/dev/sda1": 50.0,
		"/dev/sda2": 0.0,
	}
	for _, m := range metrics {
		if m.Name != "disk_usage" {
			t.Errorf("metric name = %q, want disk_usage", m.Name)
		}
		if m.TsNs != uint64(ts) {
			t.Errorf("TsNs = %d, want %d", m.TsNs, ts)
		}
		fs := m.Tags["name"]
		w, ok := want[fs]
		if !ok {
			t.Errorf("unexpected fs %q", fs)
			continue
		}
		if m.NumValue == nil || *m.NumValue != w {
			t.Errorf("fs %s usage = %v, want %v", fs, m.NumValue, w)
		}
	}
}

func TestParseDfOutput_SkipsSpecialFilesystems(t *testing.T) {
	tk := &DfTask{}
	// 仅包含特殊文件系统，应返回错误
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"/dev/loop0      100000000   50000000   50000000  50% /snap",
		"tmpfs           200000000   10000000  190000000   5% /run",
		"udev            300000000          0  300000000   0% /dev",
		"devtmpfs        400000000          0  400000000   0% /dev",
	}, "\n")
	metrics, err := tk.ParseDfOutput(output, 1)
	if err == nil {
		t.Errorf("expected error when no valid lines, got %d metrics", len(metrics))
	}
	if len(metrics) != 0 {
		t.Errorf("len(metrics) = %d, want 0", len(metrics))
	}
}

func TestParseDfOutput_SkipsMalformedLines(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"too few fields",
		"/dev/sda1        notANumber   500000000  500000000  50% /",
		"/dev/sda2        1000000000   notANumber 500000000  50% /home",
		"/dev/sda3        1000000000   500000000  500000000  50% /data",
		"",
	}, "\n")
	metrics, err := tk.ParseDfOutput(output, 1)
	if err != nil {
		t.Fatalf("ParseDfOutput: %v", err)
	}
	if len(metrics) != 1 {
		t.Fatalf("len = %d, want 1 (only sda3 valid)", len(metrics))
	}
	if metrics[0].Tags["name"] != "/dev/sda3" {
		t.Errorf("got fs %q, want /dev/sda3", metrics[0].Tags["name"])
	}
}

func TestParseDfOutput_TotalBlocksZero(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks Used Available Capacity Mounted on",
		"/dev/sda1                 0    0         0       0% /weird",
	}, "\n")
	metrics, err := tk.ParseDfOutput(output, 0)
	if err != nil {
		t.Fatalf("ParseDfOutput: %v", err)
	}
	if len(metrics) != 1 {
		t.Fatalf("len = %d, want 1", len(metrics))
	}
	if *metrics[0].NumValue != 0.0 {
		t.Errorf("zero total blocks should yield 0%% usage, got %v", *metrics[0].NumValue)
	}
}

func TestParseDfOutput_FiltersHostContainerMountsAndDedupes(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem           1B-blocks       Used  Available Capacity Mounted on",
		"overlay           418916810752 288293994496 112503873536      72% /",
		"/dev/mapper/k3sguest-ubuntu--lv 418916810752 288293994496 112503873536 72% /host",
		"shm                   67108864          0   67108864       0% /host/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/abc/shm",
		"overlay           418916810752 288293994496 112503873536      72% /host/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/xyz/rootfs",
		"/dev/mapper/k3sguest-ubuntu--lv 418916810752 288293994496 112503873536 72% /host/boot",
		"tmpfs                  3357786112   11743232    3346042880       1% /host/run",
		"tmpfs                  5242880          0     5242880       0% /host/run/lock",
		"tmpfs                  1048576        1024     1047552       0% /host/var/lib/kubelet/pods/abc/volumes/kubernetes.io~secret/config",
		"udev                 16728895488          0 16728895488       0% /host/dev",
		"efivarfs                 131072      32768        98304      25% /host/sys/firmware/efi/efivars",
		"shm                   67108864          0   67108864       0% /dev/shm",
	}, "\n")

	metrics, err := tk.ParseDfOutput(output, 1)
	if err != nil {
		t.Fatalf("ParseDfOutput: %v", err)
	}
	if len(metrics) != 1 {
		t.Fatalf("len(metrics) = %d, want 1 (host root only): %+v", len(metrics), metrics)
	}
	if got := metrics[0].Tags["name"]; got != "/dev/mapper/k3sguest-ubuntu--lv" {
		t.Errorf("name = %q, want host root filesystem", got)
	}
}

func TestParseDfOutput_KeepsHostRealPartitions(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem           1B-blocks       Used  Available Capacity Mounted on",
		"/dev/mapper/k3sguest-ubuntu--lv 418916810752 288293994496 112503873536 72% /host",
		"/dev/mapper/k3sguest-data--lv   946999083008 461708984320 485290098688 49% /host/data",
		"overlay           418916810752 288293994496 112503873536      72% /host/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/xyz/rootfs",
		"tmpfs                  3357786112   11743232    3346042880       1% /host/run",
	}, "\n")

	metrics, err := tk.ParseDfOutput(output, 1)
	if err != nil {
		t.Fatalf("ParseDfOutput: %v", err)
	}
	if len(metrics) != 2 {
		t.Fatalf("len(metrics) = %d, want 2 (host root + host data): %+v", len(metrics), metrics)
	}
	got := map[string]bool{}
	for _, m := range metrics {
		got[m.Tags["name"]] = true
	}
	for _, want := range []string{"/dev/mapper/k3sguest-ubuntu--lv", "/dev/mapper/k3sguest-data--lv"} {
		if !got[want] {
			t.Errorf("missing real host filesystem %q in %v", want, got)
		}
	}
}
