package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// TestTaskstatsLayoutOffsets 锚定 struct taskstats 成员偏移（与 clang
// LP64 offsetof 输出逐一核对：sizeof=432；aligned(8) 属性在 ac_uid/ac_etime
// 等成员前产生 4 字节空洞——ac_uid=120 而非 116）。布局表（uapi
// linux/taskstats.h v6.6）或 ABI 规则变动即红。
func TestTaskstatsLayoutOffsets(t *testing.T) {
	want := map[string]int{
		"version":               0,
		"ac_exitcode":           4,
		"ac_flag":               8,
		"ac_nice":               9,
		"cpu_count":             16,
		"cpu_delay_total":       24,
		"blkio_count":           32,
		"blkio_delay_total":     40,
		"swapin_count":          48,
		"swapin_delay_total":    56,
		"cpu_run_real_total":    64,
		"cpu_run_virtual_total": 72,
		"ac_comm":               80,
		"ac_sched":              112,
		"ac_pad":                113,
		"ac_uid":                120, // aligned(8) 空洞
		"ac_etime":              144, // aligned(8) 空洞
		"freepages_delay_total": 320,
		"thrashing_delay_total": 336,
		"ac_btime64":            344,
		"compact_delay_total":   360,
		"ac_tgid":               368,
		"ac_tgetime":            376,
		"ac_exe_inode":          392,
		"wpcopy_delay_total":    408,
		"irq_delay_total":       424,
	}
	for name, off := range want {
		if got := taskstatsOffsets[name]; got != off {
			t.Errorf("offset[%s] = %d, want %d (clang LP64 offsetof)", name, got, off)
		}
	}
}

// statsFixture 按锚定偏移构造 struct taskstats 二进制（全部 8 资源累计）。
func statsFixture(version uint16, delayNS uint64) []byte {
	buf := make([]byte, 432)
	binary.NativeEndian.PutUint16(buf[taskstatsOffsets["version"]:], version)
	for _, f := range []string{
		"cpu_delay_total", "blkio_delay_total", "swapin_delay_total",
		"freepages_delay_total", "thrashing_delay_total", "compact_delay_total",
		"wpcopy_delay_total", "irq_delay_total",
	} {
		binary.NativeEndian.PutUint64(buf[taskstatsOffsets[f]:], delayNS)
	}
	return buf
}

// TestParseTaskstatsPayloadFixture 按真实偏移布局解析 8 资源字段。
func TestParseTaskstatsPayloadFixture(t *testing.T) {
	acc, err := parseTaskstatsPayload(statsFixture(14, 5000000))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := TaskDelayAccum{CPU: 5e6, Blkio: 5e6, Swapin: 5e6, Freepages: 5e6,
		Thrashing: 5e6, Compact: 5e6, Wpcopy: 5e6, IRQ: 5e6}
	if acc != want {
		t.Fatalf("accum = %+v, want %+v", acc, want)
	}
}

// TestParseTaskstatsPayloadOldKernel v1 内核（载荷止于 cpu_run_virtual_total
// = 80 字节）：v8+ 字段缺席不越界、不伪造。
func TestParseTaskstatsPayloadOldKernel(t *testing.T) {
	buf := make([]byte, 80)
	binary.NativeEndian.PutUint16(buf[taskstatsOffsets["version"]:], 1)
	binary.NativeEndian.PutUint64(buf[taskstatsOffsets["cpu_delay_total"]:], 111)
	binary.NativeEndian.PutUint64(buf[taskstatsOffsets["blkio_delay_total"]:], 222)
	binary.NativeEndian.PutUint64(buf[taskstatsOffsets["swapin_delay_total"]:], 333)
	acc, err := parseTaskstatsPayload(buf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if acc.CPU != 111 || acc.Blkio != 222 || acc.Swapin != 333 {
		t.Fatalf("v1 fields wrong: %+v", acc)
	}
	if acc.Freepages != 0 || acc.Thrashing != 0 || acc.Compact != 0 || acc.Wpcopy != 0 || acc.IRQ != 0 {
		t.Fatalf("v8+ fields must be absent (0) on old kernels: %+v", acc)
	}
	// 载荷不足以覆盖 v1 delay 字段 → 错误。
	if _, err := parseTaskstatsPayload(buf[:30]); err == nil {
		t.Fatalf("payload < cpu_delay_total must error")
	}
}

// genlReplyFixture 构造内核 mk_reply 形态应答：AGGR_TGID{ TGID, NULL(pad),
// STATS }（NULL 模拟 nla_reserve_64bit 的 64 位对齐填充属性）。
func genlReplyFixture(tgid uint32, stats []byte) []byte {
	inner := nlattr(taskstatsTypeTGID, u32Bytes(tgid))
	inner = append(inner, nlattr(taskstatsTypeNULL, nil)...)
	inner = append(inner, nlattr(taskstatsTypeStats, stats)...)
	body := append(genlHeader(taskstatsCmdGet, 3), nlattr(taskstatsTypeAggrTGID, inner)...)
	return nlmsg(42, 0, 7, body)
}

func u32Bytes(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

// TestParseTaskstatsReplyAggrNested 嵌套形态解析 + 同层 TGID 配对。
func TestParseTaskstatsReplyAggrNested(t *testing.T) {
	msg := genlReplyFixture(4321, statsFixture(14, 77))
	samples, err := ParseTaskstatsReply(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(samples) != 1 {
		t.Fatalf("want 1 sample, got %d", len(samples))
	}
	if samples[0].Pid != 4321 {
		t.Fatalf("pid = %d, want 4321 (paired from sibling TGID attr)", samples[0].Pid)
	}
	if samples[0].Accum.CPU != 77 {
		t.Fatalf("cpu delay = %d, want 77", samples[0].Accum.CPU)
	}
}

// TestParseTaskstatsReplyErrno NLMSG_ERROR（消息类型 2，载荷为 errno +
// 原始 nlmsg）：非 0 → TaskstatsErrno；ACK（错误码 0）→ 无样本无错误。
func TestParseTaskstatsReplyErrno(t *testing.T) {
	errBody := append(u32Bytes(2), nlmsg(42, 0, 7, nil)...) // errno=2 + 原始请求头
	errMsg := nlmsg(2 /*NLMSG_ERROR*/, 0, 7, errBody)
	_, err := ParseTaskstatsReply(errMsg)
	var eno TaskstatsErrno
	if !errors.As(err, &eno) || eno != 2 {
		t.Fatalf("want TaskstatsErrno(2), got %v", err)
	}
	ack := nlmsg(2, 0, 7, u32Bytes(0))
	samples, err := ParseTaskstatsReply(ack)
	if err != nil || len(samples) != 0 {
		t.Fatalf("ACK should parse clean, got %v %v", samples, err)
	}
}

// TestParseTaskstatsReplyGarbage 截断/垃圾字节：不 panic、不猜后续。
func TestParseTaskstatsReplyGarbage(t *testing.T) {
	for _, in := range [][]byte{
		{},
		{0x01, 0x02},
		bytes.Repeat([]byte{0xFF}, 32),
		func() []byte { m := genlReplyFixture(1, statsFixture(14, 1)); return m[:20] }(),
	} {
		if _, err := ParseTaskstatsReply(in); err != nil {
			t.Fatalf("garbage % x must not error: %v", in, err)
		}
	}
}

// TestBuildTaskstatsRequestRoundtrip 请求报文可被属性迭代还原（type=family、
// cmd=GET、attr=TGID、值=tgid）。
func TestBuildTaskstatsRequestRoundtrip(t *testing.T) {
	msg := buildTaskstatsRequest(9, 42, 4321)
	if binary.NativeEndian.Uint32(msg[0:4]) != uint32(len(msg)) {
		t.Fatalf("nlmsg len wrong: %d vs %d", binary.NativeEndian.Uint32(msg[0:4]), len(msg))
	}
	if binary.NativeEndian.Uint16(msg[4:6]) != 42 {
		t.Fatalf("family id wrong: %d", binary.NativeEndian.Uint16(msg[4:6]))
	}
	if binary.NativeEndian.Uint32(msg[8:12]) != 9 {
		t.Fatalf("seq wrong")
	}
	if msg[nlMsgHdrLen] != taskstatsCmdGet {
		t.Fatalf("genl cmd wrong: %d", msg[nlMsgHdrLen])
	}
	attr := msg[nlMsgHdrLen+genlHdrLen:]
	if binary.NativeEndian.Uint16(attr[2:4]) != taskstatsCmdAttrTGID {
		t.Fatalf("attr type wrong: %d", binary.NativeEndian.Uint16(attr[2:4]))
	}
	if binary.NativeEndian.Uint32(attr[4:8]) != 4321 {
		t.Fatalf("attr tgid wrong")
	}
}

// newDelayacctTaskForTest 构造探测开关可用的任务（探测文件写 1）。
func newDelayacctTaskForTest(t *testing.T, fetch func(int) ([]TaskDelaySample, error)) *DelayacctTask {
	t.Helper()
	cfg := &config.AppConfig{}
	cfg.Delayacct.Enabled = true
	cfg.Delayacct.Interval = 15
	probe := filepath.Join(t.TempDir(), "task_delayacct")
	if err := os.WriteFile(probe, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := NewDelayacctTask(cfg)
	task.ProcDelayacctPath = probe
	task.Fetch = fetch
	return task
}

// TestDelayacctWindowDiff 窗口差分语义：基线轮无产出；第二轮输出增量；
// 新任务首窗口 0（先建基线）；pid 复用钳 0；退出任务移出基线。
func TestDelayacctWindowDiff(t *testing.T) {
	cum := map[uint32]TaskDelayAccum{
		100: {CPU: 1000, Blkio: 500},
		200: {CPU: 2000},
	}
	var calls int
	task := newDelayacctTaskForTest(t, func(int) ([]TaskDelaySample, error) {
		calls++
		if calls == 3 {
			// 第三轮：pid 100 复用（值回退 → 钳 0）、pid 200 退出（移出基线）、
			// pid 300 无新增累计（第二轮已建基线 42）。
			return []TaskDelaySample{
				{Pid: 100, Accum: TaskDelayAccum{CPU: 10, Blkio: 500}},
				{Pid: 300, Accum: TaskDelayAccum{CPU: 42}},
			}, nil
		}
		var out []TaskDelaySample
		for pid, acc := range cum {
			out = append(out, TaskDelaySample{Pid: pid, Accum: acc})
		}
		return out, nil
	})

	// 基线轮：无产出。
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("baseline round must emit nothing, got %d", len(got))
	}

	// 第二轮：pid100 cpu +1000、pid200 cpu +3000 → 宿主 cpu 4000ns=4µs，
	// blkio 500ns。
	cum[100] = TaskDelayAccum{CPU: 2000, Blkio: 500}
	cum[200] = TaskDelayAccum{CPU: 5000}
	cum[300] = TaskDelayAccum{CPU: 42} // 第二轮轮内出现的新任务 → 0
	got, err = task.DoCollect(time.Unix(1700000015, 0))
	if err != nil {
		t.Fatalf("round2: %v", err)
	}
	byName := map[string]float64{}
	for _, m := range got {
		byName[m.Name] = *m.NumValue
	}
	if v := byName["kernel_monitor.delayacct.cpu_delay_seconds_total"]; v != 4000.0/1e9 {
		t.Fatalf("cpu delta = %v, want %v", v, 4000.0/1e9)
	}
	if v := byName["kernel_monitor.delayacct.blkio_delay_seconds_total"]; v != 0 {
		t.Fatalf("blkio delta = %v, want 0 (no change)", v)
	}
	if len(byName) != len(delayResources) {
		t.Fatalf("host rows = %d, want %d", len(byName), len(delayResources))
	}

	// 第三轮：复用钳 0 / 退出移出 / 新任务 0 → 全零宿主行。
	got, err = task.DoCollect(time.Unix(1700000030, 0))
	if err != nil {
		t.Fatalf("round3: %v", err)
	}
	for _, m := range got {
		if m.NumValue != nil && *m.NumValue != 0 {
			t.Fatalf("round3 must be all-zero deltas (reuse clamp/exit/new-task), got %s=%v",
				m.Name, *m.NumValue)
		}
	}
}

// TestDelayacctUnsupportedProbe 探测：文件缺失 / ≠1 → unsupported + 开启指引。
func TestDelayacctUnsupportedProbe(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Delayacct.Enabled = true
	cfg.Delayacct.Interval = 15
	task := NewDelayacctTask(cfg)
	task.ProcDelayacctPath = filepath.Join(t.TempDir(), "missing")
	task.Fetch = func(int) ([]TaskDelaySample, error) {
		t.Fatalf("fetch must not run when probe fails")
		return nil, nil
	}
	if _, err := task.DoCollect(time.Now()); err == nil {
		t.Fatalf("missing probe file must fail")
	} else if want := "开启指引"; !bytes.Contains([]byte(err.Error()), []byte(want)) {
		t.Fatalf("error must carry guidance, got %q", err.Error())
	}

	zero := filepath.Join(t.TempDir(), "task_delayacct")
	if err := os.WriteFile(zero, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task.ProcDelayacctPath = zero
	_, err := task.DoCollect(time.Now())
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("kernel.task_delayacct=0")) {
		t.Fatalf("probe=0 must fail with sysctl value in message, got %v", err)
	}
}

// TestDelayacctFetchError 探测通过但 netlink 拉取失败 → unsupported
// （如 32 位主机/内核未编译 taskstats）。
func TestDelayacctFetchError(t *testing.T) {
	task := newDelayacctTaskForTest(t, func(int) ([]TaskDelaySample, error) {
		return nil, errors.New("taskstats family not available")
	})
	got, err := task.DoCollect(time.Now())
	if err == nil {
		t.Fatalf("fetch failure must surface")
	}
	if got != nil {
		t.Fatalf("error path must yield no metrics, got %d", len(got))
	}
	if want := "delayacct unsupported: fetch taskstats"; !bytes.Contains([]byte(err.Error()), []byte(want)) {
		t.Fatalf("err = %q, want prefix %q", err.Error(), want)
	}
}

// TestDelayacctContainerAttribution 容器归属：cgroup v2 夹具（cgroup.procs
// 含 pid 4321）→ 容器行按 pid 聚合；宿主行含全部任务。
func TestDelayacctContainerAttribution(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "kubepods.slice",
		"kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice",
		"cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "cgroup.controllers"), []byte("cpu memory io pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const containerPID = 4321
	if err := os.WriteFile(filepath.Join(baseDir, "kubepods.slice",
		"kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice",
		"cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
		"cgroup.procs"), []byte("4321\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.AppConfig{}
	cfg.Delayacct.Enabled = true
	cfg.Delayacct.Interval = 15
	cfg.ContainerAttribution.Enabled = true
	cfg.ContainerAttribution.TopK = 16
	cfg.ContainerAttribution.MaxGroups = 512
	cfg.ContainerAttribution.MaxDepth = 8
	probe := filepath.Join(t.TempDir(), "task_delayacct")
	if err := os.WriteFile(probe, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := NewDelayacctTask(cfg)
	task.ProcDelayacctPath = probe
	task.ContainerBase = baseDir

	cum := map[uint32]TaskDelayAccum{
		containerPID: {CPU: 100},
		7777:         {CPU: 200},
	}
	task.Fetch = func(int) ([]TaskDelaySample, error) {
		var out []TaskDelaySample
		for pid, acc := range cum {
			out = append(out, TaskDelaySample{Pid: pid, Accum: acc})
		}
		return out, nil
	}

	// 基线。
	if _, err := task.DoCollect(time.Unix(1700000000, 0)); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	// 第二轮：容器 pid +300ns、宿主进程 +400ns → 宿主 700、容器 300。
	cum[containerPID] = TaskDelayAccum{CPU: 400}
	cum[7777] = TaskDelayAccum{CPU: 600}
	got, err := task.DoCollect(time.Unix(1700000015, 0))
	if err != nil {
		t.Fatalf("round2: %v", err)
	}
	hostCPU := -1.0
	containerCPU := -1.0
	containerTags := map[string]string{}
	for _, m := range got {
		switch m.Name {
		case "kernel_monitor.delayacct.cpu_delay_seconds_total":
			hostCPU = *m.NumValue
		case "kernel_monitor.container.delayacct.cpu_delay_seconds_total":
			containerCPU = *m.NumValue
			containerTags = m.Tags
		}
	}
	if hostCPU != 700.0/1e9 {
		t.Fatalf("host cpu delta = %v, want %v", hostCPU, 700.0/1e9)
	}
	if containerCPU != 300.0/1e9 {
		t.Fatalf("container cpu delta = %v, want %v", containerCPU, 300.0/1e9)
	}
	if containerTags["container_id"] == "" {
		t.Fatalf("container rows must carry container_id tag, got %v", containerTags)
	}
}

// TestDelayacctDefaultFetch 默认平台 Fetch 分支冒烟：非 Linux 平台返回
// unsupported；Linux 平台取决于内核（探测文件为夹具、真实 netlink 可能成功
// 或失败）——两者都只记日志不判失败（真实内核冒烟见 README 说明）。
func TestDelayacctDefaultFetch(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Delayacct.Enabled = true
	cfg.Delayacct.Interval = 15
	probe := filepath.Join(t.TempDir(), "task_delayacct")
	if err := os.WriteFile(probe, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := NewDelayacctTask(cfg)
	task.ProcDelayacctPath = probe
	// 未覆写 Fetch → 默认平台实现。
	if _, err := task.DoCollect(time.Now()); err != nil {
		t.Logf("default fetch error (expected on non-linux / uncompiled kernel): %v", err)
	}
}
