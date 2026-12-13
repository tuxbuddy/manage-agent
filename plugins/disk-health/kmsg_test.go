package main

import (
	"strings"
	"syscall"
	"testing"
)

// kmsgLine 构造一条 kmsg 记录："prio,seq,ts,flags;text"。
func kmsgLine(ts int64, text string) string {
	return "4,1234," + itoa(ts) + ",-;" + text + "\n"
}

// TestKmsgConsumeFiltersAndSplits：时间下界过滤 + I/O error 行匹配 +
// 设备名抽取 + 样本有界。
func TestKmsgConsumeFiltersAndSplits(t *testing.T) {
	scan := KmsgScan{ByDev: map[string]int64{}}
	rec := kmsgLine(100, "usb 1-1: USB disconnect, device number 2") +
		kmsgLine(200, "blk_update_request: I/O error, dev sda, sector 2621440 op 0x0:(READ 0) flags 0x80740 class 0") +
		kmsgLine(300, "Buffer I/O error on dev nvme0n1p2, logical block 12, lost async page write") +
		kmsgLine(400, "blk_update_request: I/O error, dev sda, sector 2621696 op 0x1:(WRITE 1) flags 0x80740 class 0") +
		kmsgLine(50, "blk_update_request: I/O error, dev old, sector 1 op 0x0:(READ 0)") // 下界之前
	scan.consume(rec, 100)

	if scan.Total != 3 {
		t.Fatalf("窗口内应 3 条（下界前 1 条被过滤），got %d", scan.Total)
	}
	if scan.ByDev["sda"] != 2 || scan.ByDev["nvme0n1p2"] != 1 {
		t.Fatalf("按设备计数错误: %+v", scan.ByDev)
	}
	if len(scan.Samples) != 3 {
		t.Fatalf("样本应 3 条，got %d", len(scan.Samples))
	}
}

// TestKmsgConsumeNoDev：识别不出设备名归 unknown（不猜）。
func TestKmsgConsumeNoDev(t *testing.T) {
	scan := KmsgScan{ByDev: map[string]int64{}}
	scan.consume(kmsgLine(1000, "Buffer I/O error, lost data"), 0)
	if scan.Total != 1 || scan.ByDev["unknown"] != 1 {
		t.Fatalf("应归 unknown: %+v", scan)
	}
}

// TestKmsgConsumeQuietLines：非 I/O error 行与时间下界外的行不计。
func TestKmsgConsumeQuietLines(t *testing.T) {
	scan := KmsgScan{ByDev: map[string]int64{}}
	scan.consume(kmsgLine(1000, "EXT4-fs (sda1): mounted filesystem with ordered mode")+
		kmsgLine(1000, "blk_update_request: I/O error, dev sdb, sector 9 op 0x0:(READ 0)")+
		kmsgLine(10, "blk_update_request: I/O error, dev sdc, sector 9 op 0x0:(READ 0)"), 100)
	if scan.Total != 1 || scan.ByDev["sdb"] != 1 {
		t.Fatalf("应只计窗口内 I/O error: %+v", scan)
	}
}

// TestKmsgSampleCap：样本条数与单条长度有界（防产物膨胀）。
func TestKmsgSampleCap(t *testing.T) {
	scan := KmsgScan{ByDev: map[string]int64{}}
	var rec string
	for i := 0; i < kmsgMaxSamples+5; i++ {
		rec += kmsgLine(int64(1000+i), "blk_update_request: I/O error, dev sdz, sector "+itoa(int64(i))+
			" op 0x0:(READ 0) "+strings.Repeat("x", 500))
	}
	scan.consume(rec, 0)
	if len(scan.Samples) != kmsgMaxSamples {
		t.Fatalf("样本应封顶 %d，got %d", kmsgMaxSamples, len(scan.Samples))
	}
	for _, s := range scan.Samples {
		if len(s) > kmsgSampleLen {
			t.Fatalf("样本应截断到 %d，got %d", kmsgSampleLen, len(s))
		}
	}
	if scan.Total != kmsgMaxSamples+5 {
		t.Fatalf("Total 不受样本封顶影响: %d", scan.Total)
	}
}

// TestKmsgTimestamp：头部时间戳解析（缺段/非数字拒绝）。
func TestKmsgTimestamp(t *testing.T) {
	if ts, ok := kmsgTimestamp("4,123,456789,-"); !ok || ts != 456789 {
		t.Fatalf("ts = %d %v", ts, ok)
	}
	if _, ok := kmsgTimestamp("4,123"); ok {
		t.Fatal("缺时间戳段应拒绝")
	}
	if _, ok := kmsgTimestamp("4,123,abc,-"); ok {
		t.Fatal("非数字时间戳应拒绝")
	}
}

// TestScanKmsgReadStopsOnEAGAIN：读端追平（EAGAIN）必须立即结束扫描——
// 这是「裸 syscall 而非 os.File」的回归护栏：poller 语义下这里会永远阻塞
// （容器实测挂死，见 kmsg.go 头注释）。
func TestScanKmsgReadStopsOnEAGAIN(t *testing.T) {
	rec := kmsgLine(1000, "blk_update_request: I/O error, dev sdd, sector 7 op 0x0:(READ 0)")
	calls := 0
	scan := scanKmsgRead(0, func(buf []byte) (int, error) {
		calls++
		if calls == 1 {
			return copy(buf, rec), nil
		}
		return 0, syscall.EAGAIN
	})
	if !scan.Available || scan.Total != 1 || scan.ByDev["sdd"] != 1 {
		t.Fatalf("scan = %+v", scan)
	}
	if calls != 2 {
		t.Fatalf("应在第 2 次读（EAGAIN）停止，calls=%d", calls)
	}
}

// TestScanKmsgReadErrorBeforeData：首读即硬错误 → Available=false + 原因。
func TestScanKmsgReadErrorBeforeData(t *testing.T) {
	scan := scanKmsgRead(0, func(buf []byte) (int, error) {
		return 0, syscall.EPERM
	})
	if scan.Available || scan.Reason == "" {
		t.Fatalf("硬错误应不可用: %+v", scan)
	}
}
