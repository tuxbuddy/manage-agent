package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- 假执行面（记录调用，按注入 handler 出结果） ----

type fakeRun struct {
	calls   []string // 每次调用 "bin args…"
	handler func(bin string, args []string) (string, int, error)
}

func (f *fakeRun) run(_ context.Context, bin string, args ...string) (string, int, error) {
	f.calls = append(f.calls, bin+" "+strings.Join(args, " "))
	if f.handler != nil {
		return f.handler(bin, args)
	}
	return "", 0, nil
}

// 取证输出样本（JSON 版式依据 smartctl 7.x / nvme-cli 的公开 JSON 形态与
// 华佗 parse* 的字段口径合成——开发环境无真机工具，与 testdata README 的
// 合成口径一致，不冒充真机抓取）。
const (
	// smartctl --json=c：健康 + ASC/ASCQ + 温度 + 缺陷/错误计数/样例 LBA。
	scsiForensicsJSON = `{
		"smartctl": {"exit_status": 0},
		"smart_status": {"passed": true, "scsi": {"asc": 48, "ascq": 0}},
		"temperature": {"current": 35, "drive_trip": 68},
		"scsi_grown_defect_list": 4,
		"scsi_error_counter_log": {
			"read": {"gigabytes_processed": 1234.5, "errors_corrected_by_eccdelayed": 1,
				"errors_corrected_by_rereads_rewrites": 2, "total_uncorrected_errors": 0},
			"write": {"total_uncorrected_errors": 1},
			"verify": {}
		},
		"scsi_pending_defects": {"count": 2, "table": [{"lba": 262144}, {"lba": 262272}]}
	}`
	// nvme smart-log -o json（含展开对象形态的 critical_warning 由单测另供）。
	nvmeSmartLogJSON = `{"critical_warning":0,"temperature":41,"media_errors":17,"percentage_used":91}`
	// nvme error-log -o json：首条空（error_count=0）不保留，次条保留。
	nvmeErrorLogJSON = `[{"error_count":0},
		{"error_count":3,"sqid":1,"status_code_type":0,"status_code":5,"nsid":1,"lba":262144}]`
)

// newForensicsFixtureEnv 构造带取证面的完整采集 fixture（sda + nvme0n1、
// kmsg 双盘各 1 条 I/O 错误 → 两盘均触发）。
func newForensicsFixtureEnv(t *testing.T) (collectEnv, *fakeRun, string) {
	t.Helper()
	blockRoot := t.TempDir()
	for _, d := range []string{"sda", "nvme0n1"} {
		if err := os.MkdirAll(filepath.Join(blockRoot, d), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	statePath := filepath.Join(t.TempDir(), "disk_health.state.json")

	ata := readTestdata(t, "smartctl_ata_degraded.out")
	nvme := readTestdata(t, "smartctl_nvme_degraded.out")
	fake := &fakeRun{}
	fake.handler = func(_ string, args []string) (string, int, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "--json=c"):
			return scsiForensicsJSON, 0, nil
		case strings.Contains(joined, "smart-log"):
			return nvmeSmartLogJSON, 0, nil
		case strings.Contains(joined, "error-log"):
			return nvmeErrorLogJSON, 0, nil
		}
		return "", 1, nil
	}
	fc := &forensicsCollector{
		nvme: "nvme", smartctl: "smartctl",
		run: fake.run, timeout: time.Second, maxBytes: forensicsMaxOutput,
	}
	env := collectEnv{
		blockRoot: blockRoot,
		edacRoot:  filepath.Join("testdata", "edac"),
		hwmonRoot: filepath.Join("testdata", "hwmon"),
		scanKmsg: func(int64) KmsgScan {
			return KmsgScan{Available: true, Total: 2,
				ByDev: map[string]int64{"sda": 1, "nvme0n1": 1}}
		},
		uptime: func() (float64, error) { return 100000, nil },
		smart: &smartCollector{
			smartctl: "smartctl",
			run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if strings.HasSuffix(args[len(args)-1], "nvme0n1") {
					return []byte(nvme), nil
				}
				return []byte(ata), nil
			},
		},
		forensics:         fc,
		forensicsCooldown: 60 * time.Second,
	}
	return env, fake, statePath
}

// ---- 触发与冷却 ----

// TestForensicTrigger：kmsg 错误 / SMART 计数上升 / 两者 / 无触发。
func TestForensicTrigger(t *testing.T) {
	smart := &SMARTData{Reallocated: 10, PercentageUsed: -1, CriticalWarning: -1}
	prev := &devState{Reallocated: 4}
	clean := &SMARTData{Reallocated: 4, PercentageUsed: -1, CriticalWarning: -1}

	if got := forensicTrigger(0, nil, nil); got != "" {
		t.Errorf("无触发应为空串, got %q", got)
	}
	if got := forensicTrigger(3, nil, nil); got != ForensicTriggerKmsg {
		t.Errorf("kmsg 触发 = %q", got)
	}
	if got := forensicTrigger(0, smart, prev); got != ForensicTriggerTrend {
		t.Errorf("趋势触发 = %q", got)
	}
	// kmsg + 趋势同时触发：逗号连接（标签值域有界）。
	if got := forensicTrigger(1, smart, prev); got != "kmsg_io_error,smart_trend" {
		t.Errorf("双触发 = %q", got)
	}
	// 有基线但计数未上升 → 不触发趋势。
	if got := forensicTrigger(0, clean, prev); got != "" {
		t.Errorf("计数未上升不应触发, got %q", got)
	}
	// 无基线（首跑）→ 无趋势触发（kmsg 独立判定）。
	if got := forensicTrigger(0, smart, nil); got != "" {
		t.Errorf("无基线不应趋势触发, got %q", got)
	}
}

// TestInForensicCooldown：冷却窗口边界、状态缺失/损坏、零值关闭。
func TestInForensicCooldown(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	cooldown := 60 * time.Second

	within := now.Add(-59 * time.Second).Format(time.RFC3339)
	if !inForensicCooldown(within, cooldown, now) {
		t.Error("59s 前执行 → 应在冷却内")
	}
	expired := now.Add(-61 * time.Second).Format(time.RFC3339)
	if inForensicCooldown(expired, cooldown, now) {
		t.Error("61s 前执行 → 冷却应已过")
	}
	if inForensicCooldown("", cooldown, now) {
		t.Error("无记录不应冷却")
	}
	if inForensicCooldown("not-a-time", cooldown, now) {
		t.Error("损坏时间戳不应冷却（宁可多取证一次）")
	}
	if inForensicCooldown(within, 0, now) {
		t.Error("cooldown=0 不应冷却")
	}
	// 默认冷却时长对齐华佗 60s。
	if DefaultForensicsCooldown != 60*time.Second {
		t.Errorf("DefaultForensicsCooldown = %v, want 60s", DefaultForensicsCooldown)
	}
}

// TestCollectionStatus：状态机聚合（华佗 collectionStatus 同语义）。
func TestCollectionStatus(t *testing.T) {
	cases := []struct {
		hasEvidence bool
		reasons     []string
		want        string
	}{
		{true, nil, ForensicOK},
		{true, []string{reasonParseError}, ForensicPartial},
		{false, []string{reasonToolUnavailable}, ForensicUnsupported},
		{false, []string{reasonToolUnavailable, reasonTimeout}, ForensicUnsupported},
		{false, []string{reasonTimeout}, ForensicTimeout},
		{false, []string{reasonExecError}, ForensicError},
		{false, nil, ForensicError},
	}
	for _, c := range cases {
		if got := collectionStatus(c.hasEvidence, c.reasons); got != c.want {
			t.Errorf("collectionStatus(%v, %v) = %q, want %q",
				c.hasEvidence, c.reasons, got, c.want)
		}
	}
}

// ---- 解析 ----

func TestParseNVMeSmartLog(t *testing.T) {
	smart, valid, complete := parseNVMeSmartLog([]byte(nvmeSmartLogJSON))
	if !valid || !complete {
		t.Fatalf("样本解析 valid=%v complete=%v", valid, complete)
	}
	if smart.CriticalWarning == nil || *smart.CriticalWarning != 0 {
		t.Errorf("critical_warning = %+v", smart.CriticalWarning)
	}
	if smart.MediaErrorsTotal == nil || *smart.MediaErrorsTotal != 17 {
		t.Errorf("media_errors = %+v", smart.MediaErrorsTotal)
	}

	// 展开对象形态（部分 nvme-cli 版本）：{"critical_warning":{"value":4}}。
	expanded := `{"critical_warning":{"value":4}}`
	smart, valid, complete = parseNVMeSmartLog([]byte(expanded))
	if !valid || !complete || smart.CriticalWarning == nil || *smart.CriticalWarning != 4 {
		t.Fatalf("展开形态 = %+v valid=%v complete=%v", smart, valid, complete)
	}

	// 只有一个键 → valid 但 complete=false（另一键缺席/解析失败）。
	partial := `{"critical_warning":"oops"}`
	if _, valid, complete := parseNVMeSmartLog([]byte(partial)); valid || complete {
		t.Fatalf("坏值应 valid=false complete=false, got %v %v", valid, complete)
	}
	if _, valid, _ := parseNVMeSmartLog([]byte("not-json")); valid {
		t.Fatal("非 JSON 不应 valid")
	}
}

func TestParseNVMeErrorLog(t *testing.T) {
	entries, valid, complete := parseNVMeErrorLog([]byte(nvmeErrorLogJSON))
	if !valid || !complete {
		t.Fatalf("样本解析 valid=%v complete=%v", valid, complete)
	}
	if len(entries) != 1 {
		t.Fatalf("保留条数 = %d, want 1（空条目跳过）: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.StatusCodeType != 0 || e.StatusCode != 5 || e.NSID != 1 || e.LBA != 262144 {
		t.Errorf("错误日志条目 = %+v", e)
	}

	// {"errors":[…]} 包装形态。
	wrapped := `{"errors":[{"error_count":1,"sct":0,"sc":2,"nsid":2,"lba":4096}]}`
	entries, valid, _ = parseNVMeErrorLog([]byte(wrapped))
	if !valid || len(entries) != 1 || entries[0].LBA != 4096 {
		t.Fatalf("包装形态 = %+v valid=%v", entries, valid)
	}

	// 管理命令噪声过滤（sqid=0 且 sct=0 且 sc∈{1,2}）。
	noise := `[{"error_count":1,"sqid":0,"sct":0,"sc":1,"nsid":1,"lba":0}]`
	entries, valid, _ = parseNVMeErrorLog([]byte(noise))
	if !valid || len(entries) != 0 {
		t.Fatalf("管理噪声不应保留: %+v valid=%v", entries, valid)
	}

	// 上限 8 条。
	var many []string
	for i := 0; i < 12; i++ {
		many = append(many, `{"error_count":1,"sct":1,"sc":1,"nsid":1,"lba":1}`)
	}
	entries, valid, _ = parseNVMeErrorLog([]byte("[" + strings.Join(many, ",") + "]"))
	if !valid || len(entries) != forensicsMaxErrorLog {
		t.Fatalf("条数 = %d, want %d", len(entries), forensicsMaxErrorLog)
	}

	if _, valid, _ := parseNVMeErrorLog([]byte("oops")); valid {
		t.Fatal("非 JSON 不应 valid")
	}
}

func TestParseSCSIHealth(t *testing.T) {
	ev, trusted, complete, exit := parseSCSIHealth([]byte(scsiForensicsJSON))
	if !trusted || !complete {
		t.Fatalf("样本解析 trusted=%v complete=%v", trusted, complete)
	}
	if exit == nil || *exit != 0 {
		t.Errorf("reportedExit = %+v", exit)
	}
	if ev.SmartPassed == nil || !*ev.SmartPassed {
		t.Errorf("smart_passed = %+v", ev.SmartPassed)
	}
	if ev.InformationException == nil || ev.InformationException.ASC != 48 {
		t.Errorf("ASC/ASCQ = %+v", ev.InformationException)
	}
	if ev.Temperature == nil || ev.Temperature.CurrentCelsius != 35 ||
		ev.Temperature.TripCelsius != 68 {
		t.Errorf("temperature = %+v", ev.Temperature)
	}
	if ev.GrownDefectCount == nil || *ev.GrownDefectCount != 4 {
		t.Errorf("grown defects = %+v", ev.GrownDefectCount)
	}
	if ev.Read == nil || ev.Read.GigabytesProcessed == nil ||
		*ev.Read.GigabytesProcessed != 1234.5 ||
		ev.Read.UncorrectedErrors == nil || *ev.Read.UncorrectedErrors != 0 {
		t.Errorf("read 组 = %+v", ev.Read)
	}
	if ev.Write == nil || ev.Write.UncorrectedErrors == nil ||
		*ev.Write.UncorrectedErrors != 1 {
		t.Errorf("write 组 = %+v", ev.Write)
	}
	if ev.Verify != nil {
		t.Errorf("空 verify 组不应产出: %+v", ev.Verify)
	}
	if ev.PendingDefects == nil || ev.PendingDefects.Count != 2 ||
		ev.PendingDefects.SampleLBAs == nil || len(*ev.PendingDefects.SampleLBAs) != 2 ||
		(*ev.PendingDefects.SampleLBAs)[0] != 262144 {
		t.Errorf("pending defects = %+v", ev.PendingDefects)
	}

	// 非 JSON / 空字段 → 不可信。
	if _, trusted, _, _ := parseSCSIHealth([]byte("garbage")); trusted {
		t.Fatal("非 JSON 不应 trusted")
	}
	// 关键字段解析失败 → complete=false（partial 判定用）。
	bad := `{"smart_status":{"passed":"maybe"}}`
	if _, trusted, complete, _ := parseSCSIHealth([]byte(bad)); trusted || complete {
		t.Fatalf("坏值 trusted=%v complete=%v, want false false", trusted, complete)
	}
}

func TestParseSmartctlHealthText(t *testing.T) {
	// exit bit3 = 健康不达标（独立于措辞）。
	ev := parseSmartctlHealthText([]byte("whatever"), 1<<3)
	if ev == nil || ev.SmartPassed == nil || *ev.SmartPassed {
		t.Fatalf("bit3 应判定不达标: %+v", ev)
	}
	// 总体健康行。
	ev = parseSmartctlHealthText([]byte("SMART overall-health self-assessment test result: PASSED\n"), 0)
	if ev == nil || ev.SmartPassed == nil || !*ev.SmartPassed {
		t.Fatalf("PASSED 行应解析: %+v", ev)
	}
	ev = parseSmartctlHealthText([]byte("SMART Health Status: OK\n"), 0)
	if ev == nil || ev.SmartPassed == nil || !*ev.SmartPassed {
		t.Fatalf("OK 行应解析: %+v", ev)
	}
	if ev := parseSmartctlHealthText([]byte("no health line"), 0); ev != nil {
		t.Fatalf("认不出应返回 nil: %+v", ev)
	}
}

// ---- 取证执行与降级 ----

func TestCollectNVMe(t *testing.T) {
	ctx := context.Background()

	// 双命令成功 → 字段齐全、无原因 → ok。
	fake := &fakeRun{}
	fc := &forensicsCollector{nvme: "nvme", run: fake.run, timeout: time.Second, maxBytes: forensicsMaxOutput}
	fake.handler = func(_ string, args []string) (string, int, error) {
		if strings.Contains(strings.Join(args, " "), "error-log") {
			return nvmeErrorLogJSON, 0, nil
		}
		return nvmeSmartLogJSON, 0, nil
	}
	ev, reasons := fc.collectNVMe(ctx, "nvme0n1")
	if ev == nil || len(reasons) != 0 {
		t.Fatalf("双成功 ev=%+v reasons=%v", ev, reasons)
	}
	if *ev.MediaErrorsTotal != 17 || ev.ErrorLog == nil || len(*ev.ErrorLog) != 1 {
		t.Fatalf("取证节 = %+v", ev)
	}
	if collectionStatus(ev != nil, reasons) != ForensicOK {
		t.Fatalf("状态 = %s", collectionStatus(ev != nil, reasons))
	}

	// error-log 失败但 smart-log 可信 → partial（证据保留）。
	fake.handler = func(_ string, args []string) (string, int, error) {
		if strings.Contains(strings.Join(args, " "), "error-log") {
			return "", 1, nil
		}
		return nvmeSmartLogJSON, 0, nil
	}
	ev, reasons = fc.collectNVMe(ctx, "nvme0n1")
	if ev == nil || len(reasons) != 1 || reasons[0] != reasonExecError {
		t.Fatalf("partial ev=%+v reasons=%v", ev, reasons)
	}
	if collectionStatus(true, reasons) != ForensicPartial {
		t.Fatal("应为 partial")
	}

	// CLI 缺失 → unsupported（结构化，不硬依赖）。
	missing := &forensicsCollector{run: fake.run, timeout: time.Second}
	ev, reasons = missing.collectNVMe(ctx, "nvme0n1")
	if ev != nil || len(reasons) != 1 || reasons[0] != reasonToolUnavailable {
		t.Fatalf("缺 CLI ev=%+v reasons=%v", ev, reasons)
	}
	if collectionStatus(false, reasons) != ForensicUnsupported {
		t.Fatal("缺 CLI 应为 unsupported")
	}

	// 超时 → timeout。
	fake.handler = func(string, []string) (string, int, error) {
		return "", -1, context.DeadlineExceeded
	}
	ev, reasons = fc.collectNVMe(ctx, "nvme0n1")
	if ev != nil || collectionStatus(false, reasons) != ForensicTimeout {
		t.Fatalf("超时 ev=%+v reasons=%v", ev, reasons)
	}

	// 输出超限 → output_too_large（不吞，截断上报）。
	fake.handler = func(string, []string) (string, int, error) {
		return strings.Repeat("x", forensicsMaxOutput+1), 0, nil
	}
	small := &forensicsCollector{nvme: "nvme", run: fake.run, timeout: time.Second, maxBytes: 16}
	ev, reasons = small.collectNVMe(ctx, "nvme0n1")
	if ev != nil || len(reasons) != 1 || reasons[0] != reasonOutputTooLarge {
		t.Fatalf("超限 ev=%+v reasons=%v", ev, reasons)
	}
}

func TestCollectSCSI(t *testing.T) {
	ctx := context.Background()
	fake := &fakeRun{}
	fc := &forensicsCollector{smartctl: "smartctl", run: fake.run, timeout: time.Second, maxBytes: forensicsMaxOutput}

	// JSON 主路径成功。
	fake.handler = func(string, []string) (string, int, error) { return scsiForensicsJSON, 0, nil }
	ev, reasons := fc.collectSCSI(ctx, "sda")
	if ev == nil || len(reasons) != 0 || collectionStatus(true, reasons) != ForensicOK {
		t.Fatalf("JSON 主路径 ev=%+v reasons=%v", ev, reasons)
	}

	// 老版本 smartctl 拒绝 --json → 回退 -H 文本（仅总体健康）。
	fake.calls = nil
	fake.handler = func(_ string, args []string) (string, int, error) {
		if args[0] == "-H" {
			return "SMART overall-health self-assessment test result: PASSED\n", 0, nil
		}
		return "smartctl: Unrecognized option 'json=c'\n", 1, nil
	}
	ev, reasons = fc.collectSCSI(ctx, "sda")
	if ev == nil || ev.SmartPassed == nil || !*ev.SmartPassed {
		t.Fatalf("回退健康解析 ev=%+v", ev)
	}
	if len(reasons) != 0 || collectionStatus(true, reasons) != ForensicOK {
		t.Fatalf("回退成功应 ok: reasons=%v", reasons)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("应回退执行两条命令: %v", fake.calls)
	}

	// CLI 缺失 → unsupported。
	missing := &forensicsCollector{run: fake.run, timeout: time.Second}
	if ev, reasons := missing.collectSCSI(ctx, "sda"); ev != nil ||
		collectionStatus(false, reasons) != ForensicUnsupported {
		t.Fatalf("缺 CLI ev=%+v reasons=%v", ev, reasons)
	}

	// 执行失败（退出码位 0..2）+ 无证据 → error。
	fake.handler = func(string, []string) (string, int, error) { return "device open failed", 2, nil }
	ev, reasons = fc.collectSCSI(ctx, "sda")
	if ev != nil || collectionStatus(false, reasons) != ForensicError {
		t.Fatalf("执行失败 ev=%+v reasons=%v", ev, reasons)
	}
}

// TestRunDeviceForensicsCooldown：冷却检查在前——抑制态不执行任何命令；
// 冷却过期恢复执行并聚合状态。
func TestRunDeviceForensicsCooldown(t *testing.T) {
	ctx := context.Background()
	fake := &fakeRun{}
	fake.handler = func(string, []string) (string, int, error) { return scsiForensicsJSON, 0, nil }
	fc := &forensicsCollector{smartctl: "smartctl", run: fake.run, timeout: time.Second, maxBytes: forensicsMaxOutput}
	now := time.Now()

	// 冷却内：cooldown 态、零调用。
	fr := runDeviceForensics(ctx, fc, "sda", ForensicTriggerKmsg,
		now.Add(-30*time.Second).Format(time.RFC3339), 60*time.Second, now)
	if fr.Status != ForensicCooldown || fr.Executed || len(fake.calls) != 0 {
		t.Fatalf("冷却抑制 = %+v calls=%v", fr, fake.calls)
	}
	if fr.Trigger != ForensicTriggerKmsg || fr.Source != "smartctl" {
		t.Fatalf("抑制行应保留触发/来源: %+v", fr)
	}

	// 冷却过期：执行 → ok。
	fr = runDeviceForensics(ctx, fc, "sda", ForensicTriggerKmsg,
		now.Add(-61*time.Second).Format(time.RFC3339), 60*time.Second, now)
	if !fr.Executed || fr.Status != ForensicOK || fr.SCSI == nil {
		t.Fatalf("过期后执行 = %+v", fr)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("calls = %v", fake.calls)
	}

	// 无记录：执行。
	fr = runDeviceForensics(ctx, fc, "sda", ForensicTriggerTrend, "", 60*time.Second, now)
	if !fr.Executed || fr.Status != ForensicOK {
		t.Fatalf("无记录执行 = %+v", fr)
	}
}

// TestForensicsCycle_CollectCooldown 是核心闭环：触发 → 取证执行（命令
// 形态钉死）→ 状态落盘 → 次轮冷却抑制（不重复执行、事件面不受影响）→
// 冷却过期恢复执行。
func TestForensicsCycle_CollectCooldown(t *testing.T) {
	ctx := context.Background()
	env, fake, statePath := newForensicsFixtureEnv(t)
	const resourceID = "res_cycle_host"

	// ---- 第一轮：kmsg 触发 → 执行取证 ----
	res1 := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	if len(res1.Forensics) != 2 {
		t.Fatalf("首轮取证数 = %d, want 2: %+v", len(res1.Forensics), res1.Forensics)
	}
	byDev := map[string]ForensicResult{}
	for _, fr := range res1.Forensics {
		byDev[fr.Dev] = fr
	}
	sda := byDev["sda"]
	if !sda.Executed || sda.Status != ForensicOK || sda.SCSI == nil ||
		sda.Trigger != ForensicTriggerKmsg {
		t.Fatalf("sda 取证 = %+v", sda)
	}
	nv := byDev["nvme0n1"]
	if !nv.Executed || nv.Status != ForensicOK || nv.NVMe == nil ||
		nv.Trigger != ForensicTriggerKmsg {
		t.Fatalf("nvme0n1 取证 = %+v", nv)
	}
	// 命令形态钉死（只读、协议分工）。
	joined := strings.Join(fake.calls, "\n")
	if !strings.Contains(joined, "smartctl --health --attributes --log=error --json=c /dev/sda") {
		t.Errorf("smartctl 取证命令形态: %v", fake.calls)
	}
	if !strings.Contains(joined, "nvme smart-log -o json /dev/nvme0n1") ||
		!strings.Contains(joined, "nvme error-log -e 16 -o json /dev/nvme0n1") {
		t.Errorf("nvme 取证命令形态: %v", fake.calls)
	}
	// 取证节字段落地。
	if nv.NVMe.MediaErrorsTotal == nil || *nv.NVMe.MediaErrorsTotal != 17 {
		t.Errorf("NVMe 介质错误 = %+v", nv.NVMe)
	}
	if sda.SCSI.GrownDefectCount == nil || *sda.SCSI.GrownDefectCount != 4 {
		t.Errorf("SCSI 缺陷计数 = %+v", sda.SCSI)
	}
	// 冷却时间戳已落盘。
	st, err := loadState(statePath)
	if err != nil || st.Forensics["sda"] == "" || st.Forensics["nvme0n1"] == "" {
		t.Fatalf("冷却状态未落盘: %+v err=%v", st.Forensics, err)
	}
	// 证据产出过双契约校验，取证节透传。
	ev1 := buildForensicEvidence(res1.Forensics, resourceID, time.Now())
	if len(ev1) != 2 {
		t.Fatalf("取证证据数 = %d, want 2", len(ev1))
	}
	assertEvidenceContract(t, ev1, resourceID)

	// ---- 第二轮：冷却抑制（命令零新增、状态 cooldown、原始事件照发）----
	callsAfter1 := len(fake.calls)
	res2 := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	if len(res2.Forensics) != 2 {
		t.Fatalf("次轮取证数 = %d, want 2", len(res2.Forensics))
	}
	for _, fr := range res2.Forensics {
		if fr.Status != ForensicCooldown || fr.Executed {
			t.Fatalf("次轮应全部冷却抑制: %+v", fr)
		}
	}
	if len(fake.calls) != callsAfter1 {
		t.Fatalf("冷却期不应执行命令: %v → %v", fake.calls[:callsAfter1], fake.calls)
	}
	// 冷却态只出指标不出证据。
	if got := buildForensicEvidence(res2.Forensics, resourceID, time.Now()); len(got) != 0 {
		t.Fatalf("冷却抑制不应产证据: %+v", got)
	}
	// 冷却期原始事件独立保存：kmsg 归属计数与证据照发。
	if v := findEvidenceValue(t, filterKind(buildEvidence(&res2, resourceID, time.Now()),
		KindBlockioError), map[string]string{"dev": "sda"}); v != 1 {
		t.Fatalf("冷却期 blockio.error = %v, want 1", v)
	}
	// 冷却时间戳未被第二轮清掉。
	st2, err := loadState(statePath)
	if err != nil || st2.Forensics["sda"] != st.Forensics["sda"] {
		t.Fatalf("冷却时间戳应保留: %+v err=%v", st2.Forensics, err)
	}

	// ---- 第三轮：把时间戳改老（模拟冷却过期）→ 恢复执行 ----
	st2.Forensics = map[string]string{
		"sda":     time.Now().Add(-120 * time.Second).UTC().Format(time.RFC3339),
		"nvme0n1": time.Now().Add(-120 * time.Second).UTC().Format(time.RFC3339),
	}
	if err := saveState(statePath, st2); err != nil {
		t.Fatalf("改写状态: %v", err)
	}
	res3 := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	for _, fr := range res3.Forensics {
		if !fr.Executed || fr.Status != ForensicOK {
			t.Fatalf("冷却过期应恢复执行: %+v", fr)
		}
	}
	if len(fake.calls) <= callsAfter1 {
		t.Fatal("第三轮应新增取证命令")
	}
}

// TestForensicsEvidenceContract：质量映射（ok/partial → valid、
// unsupported → unsupported、timeout/error → error）+ 双契约校验 +
// 冷却抑制不产证据。
func TestForensicsEvidenceContract(t *testing.T) {
	const resourceID = "res_forensic_host"
	media := uint64(17)
	grown := uint64(4)
	recs := []ForensicResult{
		{Dev: "nvme0n1", Trigger: ForensicTriggerKmsg, Source: "nvme-cli",
			Status: ForensicOK, Executed: true,
			NVMe: &NVMeForensics{MediaErrorsTotal: &media}},
		{Dev: "sda", Trigger: ForensicTriggerTrend, Source: "smartctl",
			Status: ForensicPartial, Executed: true, Reasons: []string{reasonParseError},
			SCSI: &SCSIForensics{GrownDefectCount: &grown}},
		{Dev: "sdb", Trigger: ForensicTriggerKmsg, Source: "smartctl",
			Status: ForensicUnsupported, Executed: true,
			Reasons: []string{reasonToolUnavailable}},
		{Dev: "sdc", Trigger: ForensicTriggerKmsg, Source: "smartctl",
			Status: ForensicTimeout, Executed: true, Reasons: []string{reasonTimeout}},
		{Dev: "sdd", Trigger: ForensicTriggerKmsg, Source: "smartctl",
			Status: ForensicCooldown, Executed: false}, // 抑制：不产证据
	}
	records := buildForensicEvidence(recs, resourceID, time.Now())
	if len(records) != 4 {
		t.Fatalf("记录数 = %d, want 4（冷却抑制不产证据）", len(records))
	}
	assertEvidenceContract(t, records, resourceID)

	byDev := map[string]Evidence{}
	for _, e := range records {
		byDev[e.Labels["dev"]] = e
	}
	// ok → valid + 头条计数 + 取证节透传。
	ok := byDev["nvme0n1"]
	if ok.Quality != QualityValid || ok.Reason != "" || *ok.Value != 17 ||
		ok.CollectionStatus != ForensicOK || ok.NVMe == nil ||
		ok.Labels["trigger"] != ForensicTriggerKmsg {
		t.Fatalf("ok 记录 = %+v", ok)
	}
	// partial → valid（原因只进 labels）+ 取证节。
	partial := byDev["sda"]
	if partial.Quality != QualityValid || partial.Reason != "" ||
		partial.Labels["reason"] != reasonParseError ||
		partial.CollectionStatus != ForensicPartial || *partial.Value != 4 {
		t.Fatalf("partial 记录 = %+v", partial)
	}
	// unsupported → quality=unsupported + reason（value 占位 0）。
	uns := byDev["sdb"]
	if uns.Quality != QualityUnsupported || uns.Reason == "" ||
		uns.Labels["quality"] != QualityUnsupported || *uns.Value != 0 {
		t.Fatalf("unsupported 记录 = %+v", uns)
	}
	// timeout → quality=error。
	to := byDev["sdc"]
	if to.Quality != QualityError || to.Reason == "" || to.CollectionStatus != ForensicTimeout {
		t.Fatalf("timeout 记录 = %+v", to)
	}
	// kind/unit 统一走已登记的 disk.smart。
	for _, e := range records {
		if e.Kind != KindDiskSmart || e.Unit != evidenceUnit {
			t.Fatalf("kind/unit = %s/%s", e.Kind, e.Unit)
		}
	}
}

// TestForensicsMetrics：指标面按设备出 disk_health.forensics.status
// （含 cooldown 抑制行；reason/source 标签有界）。
func TestForensicsMetrics(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok",
		Forensics: []ForensicResult{
			{Dev: "sda", Trigger: ForensicTriggerKmsg, Source: "smartctl",
				Status: ForensicOK, Executed: true},
			{Dev: "nvme0n1", Trigger: ForensicTriggerKmsg, Source: "nvme-cli",
				Status: ForensicCooldown, Executed: false},
			{Dev: "sdb", Trigger: ForensicTriggerTrend, Source: "smartctl",
				Status: ForensicUnsupported, Executed: true,
				Reasons: []string{reasonToolUnavailable}},
		},
	}
	groups := buildGroups(res)
	if len(groups) != 1 {
		t.Fatalf("分组数 = %d", len(groups))
	}
	got := map[string]string{} // dev → status
	for _, m := range groups[0].Metrics {
		if m.Name != "disk_health.forensics.status" {
			continue
		}
		if m.StrValue == nil {
			t.Fatalf("status 指标缺 StrValue: %+v", m)
		}
		got[m.Tags["dev"]] = *m.StrValue
		if m.Tags["trigger"] == "" || m.Tags["source"] == "" {
			t.Errorf("status 标签不全: %+v", m.Tags)
		}
	}
	if len(got) != 3 || got["sda"] != ForensicOK ||
		got["nvme0n1"] != ForensicCooldown || got["sdb"] != ForensicUnsupported {
		t.Fatalf("status 指标 = %+v", got)
	}
	// unsupported 行带结构化 reason 标签。
	for _, m := range groups[0].Metrics {
		if m.Name == "disk_health.forensics.status" &&
			m.Tags["dev"] == "sdb" && m.Tags["reason"] == "" {
			t.Errorf("unsupported 行应带 reason: %+v", m.Tags)
		}
	}
}

// TestForensicsDisabledByConfig：cooldown<=0 关闭取证面（配置语义）。
func TestForensicsDisabledByConfig(t *testing.T) {
	ctx := context.Background()
	env, fake, statePath := newForensicsFixtureEnv(t)
	env.forensicsCooldown = 0 // 负值/零值同为关闭
	res := collectAllEnv(ctx, env, 65*time.Minute, statePath, time.Second)
	if len(res.Forensics) != 0 || len(fake.calls) != 0 {
		t.Fatalf("关闭态不应取证: %+v calls=%v", res.Forensics, fake.calls)
	}
	// 关闭态也不写冷却时间戳。
	if st, err := loadState(statePath); err == nil && len(st.Forensics) != 0 {
		t.Fatalf("关闭态不应写冷却状态: %+v", st.Forensics)
	}
}

// TestForensicsStateRoundTrip：状态文件带 forensics 字段的读写与旧文件兼容。
func TestForensicsStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	// 旧格式（无 forensics 字段）可读。
	if err := os.WriteFile(path, []byte(`{"devices":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := loadState(path)
	if err != nil || st.Forensics == nil || len(st.Forensics) != 0 {
		t.Fatalf("旧格式读取 = %+v err=%v", st.Forensics, err)
	}
	// 写入取证时间戳 → 回读一致。
	st.Forensics = map[string]string{"sda": "2026-12-15T10:00:00Z"}
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	back, err := loadState(path)
	if err != nil || back.Forensics["sda"] != "2026-12-15T10:00:00Z" {
		t.Fatalf("回读 = %+v err=%v", back.Forensics, err)
	}
	// JSON 形态含 forensics 键（供跨轮冷却）。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatal(err)
	}
	if _, ok := probe["forensics"]; !ok {
		t.Fatalf("状态 JSON 缺 forensics 键: %s", raw)
	}
}
