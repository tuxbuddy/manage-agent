package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/kmsg"
)

// kmsgLine 构造一条 kmsg 记录（"prio,seq,ts,flags;text"）；ts 单位为秒
// （内部换算微秒，贴近真实 kmsg 头部时间戳量级）。
func kmsgLine(tsSec int64, text string) string {
	return fmt.Sprintf("6,1234,%d,-;%s\n", tsSec*1_000_000, text)
}

// fixtureScan 构造注入扫描面：把夹具记录逐条回调（cutoff 过滤在共享读取
// 器语义内，这里直接给定窗口内记录），并返回扫描事实。
func fixtureScan(records []string, res kmsg.Result) func(int64, kmsg.Options, func(kmsg.Record)) kmsg.Result {
	return func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result {
		for _, rec := range records {
			line := rec
			if ts, ok := kmsg.ParseRecord(line); ok && cutoffUS > 0 && ts.TimestampUS < cutoffUS {
				continue
			}
			if r, ok := kmsg.ParseRecord(line); ok {
				fn(r)
			}
		}
		return res
	}
}

// enabledCfg 构造开启状态的测试配置（窗口/冷却/上限收紧便于断言）。
func enabledCfg() *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.App.TickInterval = 10
	cfg.App.PushInterval = 60
	cfg.KmsgRules.Enabled = true
	cfg.KmsgRules.Interval = 10
	cfg.KmsgRules.Lookback = 600
	cfg.KmsgRules.Cooldown = 300
	cfg.KmsgRules.MaxEvents = 16
	return cfg
}

// fixtureRecords 是一轮真实内核日志夹具（含命中行、排除行、普通行）。
var fixtureRecords = []string{
	kmsgLine(3599, "usb 1-1: USB disconnect, device number 2"),
	kmsgLine(3599, "EXT4-fs (sda1): mounted filesystem with ordered data mode"),
	kmsgLine(3599, "kernel BUG at mm/filemap.c:2956!"),
	kmsgLine(3599, "blk_update_request: I/O error, dev sda, sector 2621440"), // 排除：#44
	kmsgLine(3599, "EXT4-fs error (device sda1): ext4_find_entry:1611: inode #2: comm ls: bad entry in directory"),
	kmsgLine(3599, "NETDEV WATCHDOG: eth0 (igb): transmit queue 0 timed out"),
	kmsgLine(3599, "INFO: task jbd2/sda-8:251 blocked for more than 120 seconds."), // 排除：#73
}

// TestScanRound_HitsEmitAndBoundary 夹具驱动一轮扫描：命中产出事件并进
// 累计计数；排除行不命中；普通行不命中。
func TestScanRound_HitsEmitAndBoundary(t *testing.T) {
	w := NewWorker(enabledCfg())
	w.scan = fixtureScan(fixtureRecords, kmsg.Result{Opened: true, Records: int64(len(fixtureRecords)), Bytes: 4096})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }

	agg := w.scanRound(now)
	if agg.unsupport {
		t.Fatalf("不应 unsupported: %+v", agg)
	}
	// 命中：kernel_bug 1 条、ext4_fs_error 1 条、netdev_watchdog 1 条。
	if agg.hits["kernel_bug"] != 1 || agg.hits["ext4_fs_error"] != 1 || agg.hits["netdev_watchdog"] != 1 {
		t.Fatalf("hits = %+v", agg.hits)
	}
	if agg.emitted["kernel_bug"] != 1 || agg.emitted["ext4_fs_error"] != 1 {
		t.Fatalf("emitted = %+v", agg.emitted)
	}
	// 排除边界：块层 I/O error 与 hung task 不应命中任何规则。
	for rule := range agg.hits {
		if strings.Contains(rule, "blockio") || strings.Contains(rule, "hung") {
			t.Fatalf("排除行命中了规则 %s", rule)
		}
	}
	if agg.hits["kernel_oops"] != 0 {
		t.Fatal("普通行不应命中 kernel_oops")
	}
	if w.totalHits["ext4_fs_error"] != 1 || w.totalEmitted["ext4_fs_error"] != 1 {
		t.Fatalf("累计计数错误: hits=%v emitted=%v", w.totalHits, w.totalEmitted)
	}
	if agg.overflow != 0 || agg.truncated {
		t.Fatalf("agg = %+v", agg)
	}
}

// TestScanRound_CooldownSuppression 同一规则窗口内重复命中：首轮发射后，
// 冷却窗口内的后续轮只累计 suppressed（每规则每窗口去重）。
func TestScanRound_CooldownSuppression(t *testing.T) {
	w := NewWorker(enabledCfg())
	scan := fixtureScan([]string{
		kmsgLine(3599, "kernel BUG at mm/swap.c:1!"),
	}, kmsg.Result{Opened: true})
	w.scan = scan
	w.uptime = func() (float64, error) { return 3600, nil }
	base := time.Unix(1_700_000_000, 0)
	cur := base
	w.now = func() time.Time { return cur }

	agg1 := w.scanRound(base)
	if agg1.emitted["kernel_bug"] != 1 {
		t.Fatalf("首轮应发射: %+v", agg1)
	}
	// 同窗口第二轮：命中计数增长，发射被冷却抑制。
	cur = base.Add(30 * time.Second)
	agg2 := w.scanRound(cur)
	if agg2.hits["kernel_bug"] != 1 {
		t.Fatalf("第二轮命中应计数: %+v", agg2.hits)
	}
	if agg2.emitted["kernel_bug"] != 0 {
		t.Fatalf("冷却窗口内不应发射: %+v", agg2.emitted)
	}
	if w.dedup.Suppressed("kernel_bug") != 1 {
		t.Fatalf("suppressed = %d, want 1", w.dedup.Suppressed("kernel_bug"))
	}
	// 冷却窗口过后：再次发射。
	cur = base.Add(301 * time.Second)
	agg3 := w.scanRound(cur)
	if agg3.emitted["kernel_bug"] != 1 {
		t.Fatalf("窗口过后应发射: %+v", agg3)
	}
}

// TestScanRound_EventCap 单轮事件上限：不同规则超出上限的命中计入
// overflow（限速保护，不伪造发射）。
func TestScanRound_EventCap(t *testing.T) {
	cfg := enabledCfg()
	cfg.KmsgRules.MaxEvents = 2
	cfg.KmsgRules.Cooldown = 1 // 1 秒冷却：同规则多行首条发射
	w := NewWorker(cfg)
	var records []string
	// 4 条不同规则 + 同规则第 2 行：上限 2 → 2 条发射、其余溢出。
	records = append(records,
		kmsgLine(3599, "kernel BUG at a.c:1!"),
		kmsgLine(3599, "kernel BUG at b.c:1!"),
		kmsgLine(3599, "EXT4-fs error (device sda1): bad entry"),
		kmsgLine(3599, "NETDEV WATCHDOG: eth0 (igb): transmit queue 0 timed out"),
		kmsgLine(3599, "mce: [Hardware Error]: Machine check events logged"),
	)
	w.scan = fixtureScan(records, kmsg.Result{Opened: true})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }

	agg := w.scanRound(now)
	emittedTotal := int64(0)
	for _, n := range agg.emitted {
		emittedTotal += n
	}
	if emittedTotal != 2 {
		t.Fatalf("发射数应封顶 2: emitted=%v", agg.emitted)
	}
	if agg.overflow != 2 {
		t.Fatalf("overflow = %d, want 2", agg.overflow)
	}
	// 同规则第 2 行在 1s 冷却内：由冷却抑制（非溢出）。
	if w.dedup.Suppressed("kernel_bug") != 1 {
		t.Fatalf("kernel_bug suppressed = %d, want 1", w.dedup.Suppressed("kernel_bug"))
	}
	// 命中计数不受发射上限影响（如实计数）。
	totalHits := int64(0)
	for _, n := range agg.hits {
		totalHits += n
	}
	if totalHits != 5 {
		t.Fatalf("hits 总数 = %d, want 5", totalHits)
	}
}

// TestScanRound_TruncatedAndInterrupted 上限触顶与追平前读错误如实呈现
// （Truncated=true，不假装完整计数）。
func TestScanRound_TruncatedAndInterrupted(t *testing.T) {
	w := NewWorker(enabledCfg())
	w.scan = fixtureScan([]string{kmsgLine(3599, "kernel BUG at a.c:1!")},
		kmsg.Result{Opened: true, Records: 65536, Bytes: 8 << 20, Truncated: true})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }

	agg := w.scanRound(now)
	if !agg.truncated || agg.records != 65536 {
		t.Fatalf("agg = %+v", agg)
	}

	w2 := NewWorker(enabledCfg())
	w2.scan = fixtureScan([]string{kmsgLine(3599, "kernel BUG at a.c:1!")},
		kmsg.Result{Opened: true, Records: 10, Bytes: 100, ReadErr: "input/output error"})
	w2.uptime = func() (float64, error) { return 3600, nil }
	w2.now = func() time.Time { return now }
	agg2 := w2.scanRound(now)
	if !agg2.truncated || agg2.unsupport {
		t.Fatalf("读错误应标注截断而非不可用: %+v", agg2)
	}
}

// TestScanRound_UnsupportedSuspends /dev/kmsg 不可读：前 3 轮产出结构化
// unsupported（不伪造读数），超过 MaxUnsupportedRounds 后挂起扫描不再
// 打开设备（scan 不再被调用——不空转）。
func TestScanRound_UnsupportedSuspends(t *testing.T) {
	w := NewWorker(enabledCfg())
	calls := 0
	w.scan = func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result {
		calls++
		return kmsg.Result{Reason: "open /dev/kmsg: permission denied"}
	}
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }

	for i := 0; i < config.MaxUnsupportedRounds; i++ {
		agg := w.scanRound(now)
		if !agg.unsupport || !strings.Contains(agg.reason, "permission denied") {
			t.Fatalf("round %d agg = %+v", i, agg)
		}
	}
	// 连续 MaxUnsupportedRounds 轮 unsupported → 挂起。
	if !w.suspended {
		t.Fatal("连续 3 轮 unsupported 后应挂起")
	}
	scanCallsAfterSuspend := calls
	// 挂起后 scanData 不再触发扫描（零工作，不空转）。
	w.scanData()
	if calls != scanCallsAfterSuspend {
		t.Fatalf("挂起后不应再打开 /dev/kmsg: calls %d -> %d", scanCallsAfterSuspend, calls)
	}
}

// TestScanRound_UptimeFallback /proc/uptime 不可读：窗口退化为全缓冲计数
// （cutoff=0），扫描照常、事件折算退化为当前墙钟。
func TestScanRound_UptimeFallback(t *testing.T) {
	w := NewWorker(enabledCfg())
	var gotCutoff int64
	w.scan = func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result {
		gotCutoff = cutoffUS
		return fixtureScan([]string{kmsgLine(3599, "kernel BUG at a.c:1!")}, kmsg.Result{Opened: true})(cutoffUS, opts, fn)
	}
	w.uptime = func() (float64, error) { return 0, errors.New("no such file") }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }

	agg := w.scanRound(now)
	if gotCutoff != 0 {
		t.Fatalf("uptime 不可读时 cutoff 应为 0, got %d", gotCutoff)
	}
	if agg.emitted["kernel_bug"] != 1 {
		t.Fatalf("全缓冲口径下命中应发射: %+v", agg)
	}
}

// TestWorker_Disabled_DoesNotOpenKmsg 开关回归（红绿可判）：enabled=false
// 不打开 /dev/kmsg、不产生任何指标序列（零开销）。
func TestWorker_Disabled_DoesNotOpenKmsg(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.App.TickInterval = 10
	cfg.App.PushInterval = 60
	// Enabled 保持 false（零值）。
	w := NewWorker(cfg)
	calls := 0
	w.scan = func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result {
		calls++
		return kmsg.Result{Opened: true}
	}
	agg := w.scanRound(time.Unix(1_700_000_000, 0))
	if calls != 0 {
		t.Fatalf("enabled=false 不应调用扫描（打开 /dev/kmsg），calls=%d", calls)
	}
	if len(agg.hits) != 0 {
		t.Fatalf("enabled=false 不应有命中: %+v", agg)
	}
	// scanData 不产出指标。
	w.scanData()
	w.mu.Lock()
	n := len(w.metrics)
	w.mu.Unlock()
	if n != 0 {
		t.Fatalf("enabled=false 不应产出指标序列，got %d", n)
	}
}

// TestScanData_BuffersMetrics scanData 把本轮聚合指标入缓冲。
func TestScanData_BuffersMetrics(t *testing.T) {
	w := NewWorker(enabledCfg())
	w.running = true // scanData 仅在运行态工作（生产由 Start 驱动）
	w.scan = fixtureScan(fixtureRecords, kmsg.Result{Opened: true, Records: 7, Bytes: 1024})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }
	w.scanData()

	w.mu.Lock()
	n := len(w.metrics)
	w.mu.Unlock()
	if n == 0 {
		t.Fatal("scanData 应产出指标")
	}
	// 期望：3 规则 × (hits/emitted) + suppressed 无 + overflow + records
	// + bytes + truncated + unsupported = 3*2 + 5 = 11。
	if n != 11 {
		t.Fatalf("指标条数 = %d, want 11", n)
	}
}

// TestMetricsContent 指标内容抽查：counter 累计值与 unsupported 文本。
func TestMetricsContent(t *testing.T) {
	w := NewWorker(enabledCfg())
	w.running = true
	w.scan = fixtureScan(fixtureRecords, kmsg.Result{Opened: true, Records: 7, Bytes: 1024})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }
	w.scanData()

	byName := map[string][]*struct {
		num float64
		str string
		tag string
	}{}
	w.mu.Lock()
	for _, m := range w.metrics {
		var num float64
		var str string
		if m.NumValue != nil {
			num = *m.NumValue
		}
		if m.StrValue != nil {
			str = *m.StrValue
		}
		byName[m.Name] = append(byName[m.Name], &struct {
			num float64
			str string
			tag string
		}{num, str, m.Tags[tagRule]})
	}
	w.mu.Unlock()

	check := func(name, rule string, want float64) {
		t.Helper()
		for _, m := range byName[name] {
			if m.tag == rule {
				if m.num != want {
					t.Errorf("%s(%s) = %v, want %v", name, rule, m.num, want)
				}
				return
			}
		}
		t.Errorf("%s(%s) 缺席", name, rule)
	}
	check(MetricRuleHitsTotal, "kernel_bug", 1)
	check(MetricRuleHitsTotal, "ext4_fs_error", 1)
	check(MetricRuleEmittedTotal, "netdev_watchdog", 1)
	check(MetricScanRecords, "", 7)
	check(MetricScanBytes, "", 1024)
	check(MetricScanTruncated, "", 0)
	check(MetricScanUnsupported, "", 0)

	// unsupported 轮：scan_unsupported=1 + scan_error 结构化原因。
	w2 := NewWorker(enabledCfg())
	w2.running = true
	w2.scan = fixtureScan(nil, kmsg.Result{Reason: "open /dev/kmsg: operation not permitted"})
	w2.uptime = func() (float64, error) { return 3600, nil }
	w2.now = func() time.Time { return now }
	w2.scanData()
	w2.mu.Lock()
	var unsupportedVal float64
	var reason string
	for _, m := range w2.metrics {
		if m.Name == MetricScanUnsupported && m.NumValue != nil {
			unsupportedVal = *m.NumValue
		}
		if m.Name == MetricScanError && m.StrValue != nil {
			reason = *m.StrValue
		}
	}
	w2.mu.Unlock()
	if unsupportedVal != 1 {
		t.Errorf("scan_unsupported = %v, want 1", unsupportedVal)
	}
	if !strings.Contains(reason, "operation not permitted") {
		t.Errorf("scan_error = %q", reason)
	}
}

// TestFormatObservedAt 墙钟折算：wall = now - (uptime - ts/1e6)。
func TestFormatObservedAt(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	// 记录在开机后 100 秒（100_000_000us），当前开机 3600 秒 → 3500 秒前。
	got := formatObservedAt(now, true, 3600, 100_000_000)
	want := now.Add(-3500 * time.Second).UTC().Format(time.RFC3339)
	if got != want {
		t.Fatalf("observed_at = %s, want %s", got, want)
	}
	// uptime 不可得：退化为当前墙钟。
	got2 := formatObservedAt(now, false, 0, 100)
	if got2 != now.UTC().Format(time.RFC3339) {
		t.Fatalf("fallback observed_at = %s", got2)
	}
}
