package hardware

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// writeDMI 把给定的 DMI 字段写入临时目录并把它作为 dmiIDPath，测试结束后恢复。
func writeDMI(t *testing.T, fields map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range fields {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	old := dmiIDPath
	dmiIDPath = dir
	t.Cleanup(func() { dmiIDPath = old })
}

// nameValue 把指标列表压成 (名称, 值) 列表，便于比较。
func nameValue(metrics []*pb.Metric) [][2]string {
	pairs := make([][2]string, 0, len(metrics))
	for _, m := range metrics {
		pairs = append(pairs, [2]string{m.Name, m.GetStrValue()})
	}
	return pairs
}

func TestDMIMetrics(t *testing.T) {
	writeDMI(t, map[string]string{
		"bios_vendor":  " Example Vendor, Inc. \n",
		"bios_version": "2.21",
	})

	got := nameValue(dmiMetrics(
		[2]string{"bios_vendor", "bios_vendor"},
		[2]string{"bios_ver", "bios_version"},
		[2]string{"bios_release_date", "bios_date"}, // 文件不存在：跳过
	))
	want := [][2]string{{"bios_vendor", "Example Vendor, Inc."}, {"bios_ver", "2.21"}}
	if !slices.Equal(got, want) {
		t.Fatalf("dmiMetrics() = %v, want %v", got, want)
	}
}

func TestDMIMetrics_SkipsEmptyField(t *testing.T) {
	writeDMI(t, map[string]string{"board_name": "   \n"})

	if got := dmiMetrics([2]string{"baseboard_product_name", "board_name"}); len(got) != 0 {
		t.Fatalf("dmiMetrics() = %v for an empty field, want no metrics", nameValue(got))
	}
}

// 未安装 dmidecode 的系统（PATH 里找不到）退回读取内核导出的 DMI 信息
func TestGetBIOS_FallsBackToDMIWhenDmidecodeMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	writeDMI(t, map[string]string{
		"bios_vendor":  "Example Vendor, Inc.",
		"bios_version": "2.21",
		"bios_date":    "05/31/2024",
	})

	group := getBIOS()
	if group.Name != "bios" {
		t.Fatalf("group name = %q, want bios", group.Name)
	}
	want := [][2]string{
		{"bios_vendor", "Example Vendor, Inc."},
		{"bios_ver", "2.21"},
		{"bios_release_date", "05/31/2024"},
	}
	if got := nameValue(group.Metrics); !slices.Equal(got, want) {
		t.Fatalf("getBIOS() = %v, want %v", got, want)
	}
}

func TestGetBaseboard_FallsBackToDMIWhenDmidecodeMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	writeDMI(t, map[string]string{
		"board_vendor":  "Example Vendor, Inc.",
		"board_name":    "Example Board X",
		"board_version": "1.0",
		"board_serial":  "BQ1A234567",
	})

	group := getBaseboard()
	if group.Name != "baseboard" {
		t.Fatalf("group name = %q, want baseboard", group.Name)
	}
	want := [][2]string{
		{"baseboard_manufacturer", "Example Vendor, Inc."},
		{"baseboard_product_name", "Example Board X"},
		{"baseboard_version", "1.0"},
		{"baseboard_serial_number", "BQ1A234567"},
	}
	if got := nameValue(group.Metrics); !slices.Equal(got, want) {
		t.Fatalf("getBaseboard() = %v, want %v", got, want)
	}
}

// 既没有 dmidecode 也没有 DMI 信息（例如虚拟机 / 容器）时返回空指标组
func TestGetBIOS_EmptyWithoutDmidecodeAndDMI(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	writeDMI(t, nil)

	if got := getBIOS().Metrics; len(got) != 0 {
		t.Fatalf("getBIOS() = %v, want no metrics", nameValue(got))
	}
}
