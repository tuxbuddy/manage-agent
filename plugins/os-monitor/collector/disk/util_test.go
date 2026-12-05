package disk

import (
	"testing"
)

func TestParseFloat32(t *testing.T) {
	cases := []struct {
		in      string
		want    float32
		wantErr bool
	}{
		{"0", 0, false},
		{"1.5", 1.5, false},
		{"-3.25", -3.25, false},
		{"abc", 0, true},
		{"", 0, true},
	}
	for _, c := range cases {
		got, err := parseFloat32(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseFloat32(%q) expected error", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseFloat32(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseFloat32(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestIsPhysicalDevice(t *testing.T) {
	cases := []struct {
		dev  string
		want bool
	}{
		{"sda", true},
		{"sda1", true},
		{"nvme0n1", true},
		{"vda", true},
		{"hda", true},

		{"loop0", false},
		{"loop12", false},
		{"dm-0", false},
		{"ram1", false},
		{"zram0", false},
		{"sr0", false},
		{"fd0", false},
		{"nbd1", false},
		{"md0", false},
		{"bcache0", false},
		{"lvm-vol", false},
	}
	for _, c := range cases {
		if got := isPhysicalDevice(c.dev); got != c.want {
			t.Errorf("isPhysicalDevice(%q) = %v, want %v", c.dev, got, c.want)
		}
	}
}

func TestIoCount_FromLine_Valid(t *testing.T) {
	// /proc/diskstats 字段示例：
	// major minor name reads merged sectors_read time_read writes write_merge sectors_write time_write iops time_io w_time_io
	line := "  8  0 sda 100 5 800 50 200 10 1600 80 0 30 110"
	c := &ioCount{}
	if err := c.FromLine(line); err != nil {
		t.Fatalf("FromLine: %v", err)
	}
	if c.Major != "8" || c.Minor != "0" || c.Name != "sda" {
		t.Errorf("major/minor/name parse error: %+v", c)
	}
	if c.ReadCompleted != 100 || c.SectorsRead != 800 {
		t.Errorf("read fields wrong: %+v", c)
	}
	if c.WriteCompleted != 200 || c.SectorsWritten != 1600 {
		t.Errorf("write fields wrong: %+v", c)
	}
	if c.TimeSpendIo != 30 || c.WeightTimeSpentIo != 110 {
		t.Errorf("io time fields wrong: %+v", c)
	}
}

func TestIoCount_FromLine_TooFewFields(t *testing.T) {
	c := &ioCount{}
	if err := c.FromLine("8 0 sda 1 2 3"); err == nil {
		t.Errorf("expected error for too few fields")
	}
}

func TestIoCount_FromLine_BadNumber(t *testing.T) {
	c := &ioCount{}
	line := "8 0 sda NOT_A_NUMBER 5 800 50 200 10 1600 80 0 30 110"
	if err := c.FromLine(line); err == nil {
		t.Errorf("expected error for non-numeric field")
	}
}

func TestCalcIoUtilMetrics_NormalCase(t *testing.T) {
	last := &ioCount{
		ReadCompleted:    100,
		WriteCompleted:   100,
		SectorsRead:      1000,
		SectorsWritten:   1000,
		TimeSpentRead:    50,
		TimeSpentWriting: 50,
		TimeSpendIo:      500,
	}
	current := &ioCount{
		ReadCompleted:    150,
		WriteCompleted:   150,
		SectorsRead:      1500,
		SectorsWritten:   1500,
		TimeSpentRead:    100,
		TimeSpentWriting: 100,
		TimeSpendIo:      1000,
	}
	tsDiff := float32(1.0) // 1 秒
	tsNs := uint64(123)

	metrics := calcIoUtilMetrics("sda", last, current, tsDiff, tsNs)
	if len(metrics) != 8 {
		t.Fatalf("len(metrics) = %d, want 8", len(metrics))
	}

	// 收集 name -> value 方便断言
	got := map[string]float64{}
	for _, m := range metrics {
		if m.Tags["device"] != "sda" {
			t.Errorf("tag device = %q, want sda", m.Tags["device"])
		}
		if m.TsNs != tsNs {
			t.Errorf("TsNs = %d, want %d", m.TsNs, tsNs)
		}
		if m.NumValue == nil {
			t.Fatalf("nil NumValue for %s", m.Name)
		}
		got[m.Name] = *m.NumValue
	}

	// 验证关键计算:
	// diffTimeSpendIo=500, util = 500/(1000*1) * 100 = 50
	if v := got["disk_util"]; v < 49.99 || v > 50.01 {
		t.Errorf("disk_util = %v, want 50", v)
	}
	// read_completed=50 write_completed=50 sector_read=500 sector_written=500
	if got["read_completed"] != 50 {
		t.Errorf("read_completed = %v, want 50", got["read_completed"])
	}
	if got["write_completed"] != 50 {
		t.Errorf("write_completed = %v, want 50", got["write_completed"])
	}
	if got["sector_read"] != 500 {
		t.Errorf("sector_read = %v, want 500", got["sector_read"])
	}
	if got["sector_written"] != 500 {
		t.Errorf("sector_written = %v, want 500", got["sector_written"])
	}
}

func TestCalcIoUtilMetrics_NoDeltaProducesZeros(t *testing.T) {
	c := &ioCount{ReadCompleted: 1, WriteCompleted: 1, SectorsRead: 1, SectorsWritten: 1, TimeSpendIo: 1}
	metrics := calcIoUtilMetrics("sda", c, c, 1.0, 0)
	if len(metrics) != 8 {
		t.Fatalf("len(metrics) = %d, want 8", len(metrics))
	}
	for _, m := range metrics {
		if m.NumValue == nil {
			t.Fatalf("nil NumValue for %s", m.Name)
		}
		if *m.NumValue != 0 {
			t.Errorf("metric %s = %v, want 0", m.Name, *m.NumValue)
		}
	}
}
