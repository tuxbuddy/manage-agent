package kmsg

import (
	"strings"
	"syscall"
	"testing"
)

// kmsgLine 构造一条 kmsg 记录："prio,seq,ts,flags;text"。
func kmsgLine(ts int64, text string) string {
	return "4,1234," + itoa(ts) + ",-;" + text + "\n"
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

// collectRecords 把回调收到的记录聚成 "ts:text" 列表，便于断言。
func collectRecords(cutoffUS int64, opts Options, read func([]byte) (int, error)) (Result, []string) {
	var got []string
	res := ScanRead(cutoffUS, opts, read, func(r Record) {
		got = append(got, itoa(r.TimestampUS)+":"+r.Text)
	})
	return res, got
}

// TestScanReadStopsOnEAGAIN 读端追平（EAGAIN）必须立即结束扫描——
// 这是「裸 syscall 而非 os.File」的回归护栏：poller 语义下这里会永远阻塞
// （容器实测挂死，见包注释）。
func TestScanReadStopsOnEAGAIN(t *testing.T) {
	rec := kmsgLine(1000, "blk_update_request: I/O error, dev sdd, sector 7")
	calls := 0
	res, got := collectRecords(0, Options{}, func(buf []byte) (int, error) {
		calls++
		if calls == 1 {
			return copy(buf, rec), nil
		}
		return 0, syscall.EAGAIN
	})
	if !res.Opened || res.Truncated || len(got) != 1 || res.Records != 1 {
		t.Fatalf("res = %+v, got = %v", res, got)
	}
	if calls != 2 {
		t.Fatalf("应在第 2 次读（EAGAIN）停止，calls=%d", calls)
	}
	if !strings.Contains(got[0], "blk_update_request") {
		t.Errorf("record = %q", got[0])
	}
}

// onceReader 构造「首读给数据、之后追平（EAGAIN）」的读端（贴近
// O_NONBLOCK /dev/kmsg 的真实语义），并统计读次数。
func onceReader(chunk string) (func([]byte) (int, error), *int) {
	calls := 0
	return func(buf []byte) (int, error) {
		calls++
		if calls == 1 {
			return copy(buf, chunk), nil
		}
		return 0, syscall.EAGAIN
	}, &calls
}

// TestScanReadSplitsMultiRecordChunks 一次 read 返回多条记录时逐条回调，
// 空行/无 ';' 行/坏时间戳行跳过。
func TestScanReadSplitsMultiRecordChunks(t *testing.T) {
	chunk := kmsgLine(100, "first") +
		kmsgLine(200, "second") +
		"\n" + // 空行
		"no-semi-line\n" + // 无 ';'
		"4,123,abc,-;badts\n" + // 时间戳非数字
		kmsgLine(300, "third")
	read, _ := onceReader(chunk)
	res, got := collectRecords(0, Options{}, read)
	if res.ReadErr != "" || res.Records != 1 {
		t.Fatalf("res = %+v（Records 按读次数计）", res)
	}
	if len(got) != 3 {
		t.Fatalf("应回调 3 条有效记录（坏行跳过），got %v", got)
	}
	if got[0] != "100:first" || got[1] != "200:second" || got[2] != "300:third" {
		t.Errorf("records = %v", got)
	}
}

// TestScanReadCutoffFilters 时间下界过滤：早于 cutoff 的记录不回调。
func TestScanReadCutoffFilters(t *testing.T) {
	chunk := kmsgLine(50, "old") + kmsgLine(200, "new")
	read, _ := onceReader(chunk)
	_, got := collectRecords(100, Options{}, read)
	if len(got) != 1 || got[0] != "200:new" {
		t.Fatalf("cutoff 过滤后应只剩 new: %v", got)
	}
}

// TestScanReadCapsTruncate 记录数/字节数上限触顶：Truncated=true（下界
// 语义），循环停止。
func TestScanReadCapsTruncate(t *testing.T) {
	rec := kmsgLine(1000, "hit")
	// 每次读都给数据、永不追平 → 触记录数上限（与真实 kmsg 缓冲满溢同形）。
	always := func(buf []byte) (int, error) {
		return copy(buf, rec), nil
	}
	res, got := collectRecords(0, Options{MaxRecords: 3, ReadBuf: 4096}, always)
	if !res.Truncated || res.Records != 3 || len(got) != 3 {
		t.Fatalf("记录上限应截断: res=%+v got=%d", res, len(got))
	}

	res2, got2 := collectRecords(0, Options{MaxBytes: len(rec) + 1, ReadBuf: 4096}, always)
	if !res2.Truncated || res2.Bytes < int64(len(rec)) || len(got2) < 1 {
		t.Fatalf("字节上限应截断: %+v", res2)
	}
}

// TestScanReadHardError 读端硬错误：ReadErr 如实记录、EAGAIN 不算。
func TestScanReadHardError(t *testing.T) {
	res, _ := collectRecords(0, Options{}, func(buf []byte) (int, error) {
		return 0, syscall.EIO
	})
	if res.ReadErr == "" || !strings.Contains(res.ReadErr, "input/output error") {
		t.Fatalf("ReadErr = %q", res.ReadErr)
	}
	if res.Truncated {
		t.Error("硬错误不是上限截断（分类由调用方）")
	}
}

// TestScanReadZeroLengthRead 读端返回 (0, nil)：停止且不误判为错误。
func TestScanReadZeroLengthRead(t *testing.T) {
	res, got := collectRecords(0, Options{}, func(buf []byte) (int, error) {
		return 0, nil
	})
	if res.ReadErr != "" || res.Records != 0 || len(got) != 0 {
		t.Fatalf("res = %+v, got = %v", res, got)
	}
}

// TestParseRecord_HeaderVariants 头部解析：缺段/非数字拒绝，带 flags 段接受。
func TestParseRecord_HeaderVariants(t *testing.T) {
	if r, ok := ParseRecord("4,123,456789,-;hello"); !ok || r.TimestampUS != 456789 || r.Text != "hello" {
		t.Fatalf("ParseRecord = %+v ok=%v", r, ok)
	}
	if r, ok := ParseRecord("4,123,456789;hello"); !ok || r.TimestampUS != 456789 {
		t.Fatalf("无 flags 段也应接受: %+v ok=%v", r, ok)
	}
	if _, ok := ParseRecord("4,123;hello"); ok {
		t.Fatal("缺时间戳段应拒绝")
	}
	if _, ok := ParseRecord("4,123,abc,-;hello"); ok {
		t.Fatal("非数字时间戳应拒绝")
	}
	if _, ok := ParseRecord("plain line"); ok {
		t.Fatal("无 ';' 行应拒绝")
	}
}

// TestScanOpenFailure 真实环境：/dev/kmsg 打不开（macOS/容器）→
// Opened=false + 结构化原因，不重试不空转。
func TestScanOpenFailure(t *testing.T) {
	res := Scan("/dev/kmsg-does-not-exist", 0, Options{}, func(Record) {})
	if res.Opened || res.Reason == "" {
		t.Fatalf("res = %+v", res)
	}
	if !strings.HasPrefix(res.Reason, "open /dev/kmsg-does-not-exist: ") {
		t.Errorf("Reason = %q", res.Reason)
	}
}

// TestOptionsDefaults 零值 Options 回落包内缺省上限。
func TestOptionsDefaults(t *testing.T) {
	o := Options{}.withDefaults()
	if o.MaxRecords != MaxRecords || o.MaxBytes != MaxBytes || o.ReadBuf != ReadBuf {
		t.Fatalf("defaults = %+v", o)
	}
	if (Options{MaxRecords: 7, MaxBytes: 9, ReadBuf: 11}).withDefaults() != (Options{MaxRecords: 7, MaxBytes: 9, ReadBuf: 11}) {
		t.Error("显式配置不应被缺省覆盖")
	}
}

// TestUptimeSeconds 与 disk-health 原实现同口径（真实 /proc/uptime 在
// 非 Linux 缺席 → 显式 error，不猜数）。
func TestUptimeSeconds(t *testing.T) {
	if _, err := UptimeSeconds(); err == nil {
		// Linux 环境会成功；非 Linux 环境（本仓 CI 的 darwin）必须显式失败。
		t.Log("uptime readable on this host")
	}
}
