package container

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// fx 是一对注入的 cgroup/proc fixture 根。
type fx struct {
	base string
	proc string
}

// newV2 建 v2 fixture 根（cgroup.controllers 存在 → 统一层）。
func newV2(t *testing.T) fx {
	t.Helper()
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "cgroup.controllers"), "cpu memory pids\n")
	return fx{base: base, proc: t.TempDir()}
}

// scopeDir 是 systemd 驱动的容器 scope 路径（同一 pod 下多容器）。
func scopeDir(base, qos, id string) string {
	return filepath.Join(base, "kubepods.slice",
		"kubepods-"+qos+"-pod"+uidUnder+".slice",
		"cri-containerd-"+id+".scope")
}

// writeCPU 写容器 cpu.stat + cpu.max（0.5 核配额）。
func writeCPU(t *testing.T, dir string, usage, periods, throttled, throttledUS uint64) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "cpu.stat"),
		cpuStatText(usage, periods, throttled, throttledUS, true))
	writeFile(t, filepath.Join(dir, "cpu.max"), "50000 100000\n")
}

// writeMem 写容器内存样本（limit 为空串 = memory.max:max 无限）。
func writeMem(t *testing.T, dir, used, limit string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "memory.current"), used+"\n")
	if limit == "" {
		writeFile(t, filepath.Join(dir, "memory.max"), "max\n")
	} else {
		writeFile(t, filepath.Join(dir, "memory.max"), limit+"\n")
	}
}

// writeProc 写容器 cgroup.procs 与对应 pid 的 net/dev。
func writeProc(t *testing.T, f fx, dir string, pid int, ifaces map[string][4]uint64) {
	t.Helper()
	writeFile(t, filepath.Join(dir, "cgroup.procs"), strconv.Itoa(pid)+"\n")
	writeFile(t, filepath.Join(f.proc, strconv.Itoa(pid), "net", "dev"), netDevText(ifaces))
}

// byName 过滤指标（按名查表）。
func byName(ms []*agent.Metric, name string) []*agent.Metric {
	var out []*agent.Metric
	for _, m := range ms {
		if m.Name == name {
			out = append(out, m)
		}
	}
	return out
}

// metricValue 取数值（非数值指标测试内不应出现）。
func metricValue(t *testing.T, m *agent.Metric) float64 {
	t.Helper()
	if m.NumValue == nil {
		t.Fatalf("指标 %s 无数值", m.Name)
	}
	return *m.NumValue
}

// nameSet 汇总指标名集合。
func nameSet(ms []*agent.Metric) map[string]bool {
	out := map[string]bool{}
	for _, m := range ms {
		out[m.Name] = true
	}
	return out
}

// assertInDictionary 断言发射名全部在字典内。
func assertInDictionary(t *testing.T, ms []*agent.Metric) {
	t.Helper()
	dict := map[string]bool{}
	for _, n := range MetricDictionary {
		dict[n] = true
	}
	for n := range nameSet(ms) {
		if !dict[n] {
			t.Errorf("指标名 %q 不在 MetricDictionary 内", n)
		}
	}
}

// TestTask_FirstRunThenWindowDeltas 覆盖核心语义：首轮只建基线（cpu/net
// 不发、mem 瞬时量照发），次轮窗口增量正确（含配额归一、节流占比、
// netns 接口增量与归属标签）。
func TestTask_FirstRunThenWindowDeltas(t *testing.T) {
	f := newV2(t)
	dir := scopeDir(f.base, "burstable", idA)
	writeCPU(t, dir, 1000000, 100, 10, 500000)
	writeMem(t, dir, "1048576", "4194304")
	writeProc(t, f, dir, 1234, map[string][4]uint64{
		"eth0": {1000, 0, 500, 0},
		"lo":   {0, 0, 0, 0},
	})

	task := newTask(Options{BaseDir: f.base, ProcRoot: f.proc}, 60)
	ts1 := time.Unix(1000000, 0)
	m1, err := task.DoCollect(ts1)
	if err != nil {
		t.Fatalf("首轮 DoCollect: %v", err)
	}
	assertInDictionary(t, m1)
	if got := byName(m1, MetricMemUsed); len(got) != 1 || metricValue(t, got[0]) != 1048576 {
		t.Fatalf("首轮 mem_used = %+v", got)
	}
	if got := byName(m1, MetricMemLimit); len(got) != 1 || metricValue(t, got[0]) != 4194304 {
		t.Fatalf("首轮 mem_limit = %+v", got)
	}
	// 首轮不发窗口增量（累计值绝不冒充窗口值）。
	if len(byName(m1, MetricCPUUsage)) != 0 || len(byName(m1, MetricRxBytes)) != 0 {
		t.Fatal("首轮不应发 cpu/net 增量指标")
	}
	if got := byName(m1, MetricSeriesDropped); len(got) != 1 || metricValue(t, got[0]) != 0 {
		t.Fatalf("首轮 series_dropped = %+v", got)
	}
	// 归属标签端到端（cgroup 路径 → 指标标签）。
	mem := byName(m1, MetricMemUsed)[0]
	for k, want := range map[string]string{
		"container_id": idA, "container_qos": "burstable",
		"pod_uid": uidHyphen, "container_runtime": "containerd",
	} {
		if mem.Tags[k] != want {
			t.Errorf("标签 %s = %q, want %q", k, mem.Tags[k], want)
		}
	}

	// 次轮：窗口增量。
	writeCPU(t, dir, 2000000, 200, 30, 900000)
	writeProc(t, f, dir, 1234, map[string][4]uint64{
		"eth0": {1500, 1, 900, 1},
		"lo":   {0, 0, 0, 0},
	})
	m2, err := task.DoCollect(ts1.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("次轮 DoCollect: %v", err)
	}
	assertInDictionary(t, m2)

	// cpu：Δusage=1s / 窗口 10s / 配额 0.5 核 → 1/10/0.5 = 20%。
	if got := byName(m2, MetricCPUUsage); len(got) != 1 {
		t.Fatalf("次轮 cpu_usage 条数 = %d", len(got))
	} else if v := metricValue(t, got[0]); v < 19.9 || v > 20.1 {
		t.Errorf("cpu_usage = %v, want ≈20", v)
	}
	// 节流：Δnr_throttled=20 / Δnr_periods=100 → 20%。
	if got := byName(m2, MetricCPUThrottled); len(got) != 1 {
		t.Fatalf("次轮 cpu_throttled 条数 = %d", len(got))
	} else if v := metricValue(t, got[0]); v < 19.9 || v > 20.1 {
		t.Errorf("cpu_throttled = %v, want ≈20", v)
	}
	// netns 增量（eth0 与 lo 各一行）。
	rx := byName(m2, MetricRxBytes)
	var eth0Rx float64 = -1
	for _, m := range rx {
		if m.Tags["name"] == "eth0" {
			eth0Rx = metricValue(t, m)
		}
	}
	if eth0Rx != 500 {
		t.Errorf("eth0 rx_bytes = %v, want 500", eth0Rx)
	}
	if got := byName(m2, MetricTxBytes); len(got) != 2 {
		t.Errorf("tx_bytes 条数 = %d, want 2（eth0+lo）", len(got))
	}
	if got := byName(m2, MetricSeriesDropped); len(got) != 1 || metricValue(t, got[0]) != 0 {
		t.Fatalf("次轮 series_dropped = %+v", got)
	}
	// 字典覆盖：两轮并集应覆盖全部 9 个名字。
	union := nameSet(m1)
	for n := range nameSet(m2) {
		union[n] = true
	}
	if len(union) != len(MetricDictionary) {
		t.Errorf("发射名并集 = %d 个, want %d: %v", len(union), len(MetricDictionary), union)
	}
}

// TestTask_CardinalityCaps 是基数硬上限判据：Top-K 每族截断、每容器
// 接口上限、截断量显式上报（drop counter）。
func TestTask_CardinalityCaps(t *testing.T) {
	f := newV2(t)
	ids := []string{idA, idB, idC, idD}
	used := []uint64{1000, 2000, 3000, 4000}
	baseUsage := uint64(1000000)

	for i, id := range ids {
		dir := scopeDir(f.base, "burstable", id)
		writeCPU(t, dir, baseUsage, 100, 0, 0)
		// 只给 c 有限制（d 的 memory.max=max → 不发 limit 行）。
		limit := ""
		if id == idC {
			limit = "8192"
		}
		writeMem(t, dir, strconv.FormatUint(used[i], 10), limit)
		writeProc(t, f, dir, 101+i, map[string][4]uint64{
			"eth0": {0, 0, 0, 0},
			"eth1": {0, 0, 0, 0},
		})
	}

	task := newTask(Options{
		BaseDir: f.base, ProcRoot: f.proc,
		TopK: 2, MaxIfaces: 1,
	}, 60)
	ts0 := time.Unix(2000000, 0)
	m1, err := task.DoCollect(ts0)
	if err != nil {
		t.Fatalf("首轮 DoCollect: %v", err)
	}
	// 首轮 mem 族 4 个候选截到 2（d、c 保留，按用量降序）。
	if got := byName(m1, MetricMemUsed); len(got) != 2 {
		t.Fatalf("首轮 mem_used 条数 = %d, want 2", len(got))
	} else {
		if got[0].Tags["container_id"] != idD || metricValue(t, got[0]) != 4000 {
			t.Errorf("Top-1 mem = %+v", got[0])
		}
		if got[1].Tags["container_id"] != idC {
			t.Errorf("Top-2 mem = %+v", got[1])
		}
	}
	if got := byName(m1, MetricMemLimit); len(got) != 1 || got[0].Tags["container_id"] != idC {
		t.Fatalf("mem_limit 应只给有界的 c: %+v", got)
	}
	if v := metricValue(t, byName(m1, MetricSeriesDropped)[0]); v != 2 {
		t.Fatalf("首轮 series_dropped = %v, want 2（mem 族截 2）", v)
	}

	// 次轮：cpu 增量 a>b>c>d；net 流量 a>b>c>d；每容器 2 接口截到 1。
	for i, id := range ids {
		dir := scopeDir(f.base, "burstable", id)
		delta := []uint64{2000000, 1000000, 500000, 100000}[i]
		throttle := []uint64{20, 0, 0, 0}[i]
		writeCPU(t, dir, baseUsage+delta, 200, throttle, 0)
		rxDelta := []uint64{900, 400, 50, 0}[i]
		otherDelta := []uint64{100, 100, 0, 0}[i]
		writeProc(t, f, dir, 101+i, map[string][4]uint64{
			"eth0": {rxDelta, 0, 0, 0},
			"eth1": {otherDelta, 0, 0, 0},
		})
	}
	m2, err := task.DoCollect(ts0.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("次轮 DoCollect: %v", err)
	}
	assertInDictionary(t, m2)

	// mem 族：仍只发 c、d。
	if got := byName(m2, MetricMemUsed); len(got) != 2 {
		t.Errorf("次轮 mem_used 条数 = %d, want 2", len(got))
	}
	// cpu 族：Top-2 = a、b（Δusage 降序）。
	cpu := byName(m2, MetricCPUUsage)
	if len(cpu) != 2 {
		t.Fatalf("次轮 cpu_usage 条数 = %d, want 2", len(cpu))
	}
	seen := map[string]bool{}
	for _, m := range cpu {
		seen[m.Tags["container_id"]] = true
	}
	if !seen[idA] || !seen[idB] {
		t.Errorf("cpu Top-2 = %v, want {a,b}", seen)
	}
	// 节流行与 cpu_usage 同形状（Top-K 容器各一条；无节流窗口为 0）。
	throttles := byName(m2, MetricCPUThrottled)
	if len(throttles) != 2 {
		t.Fatalf("cpu_throttled 条数 = %d, want 2", len(throttles))
	}
	for _, m := range throttles {
		want := 0.0
		if m.Tags["container_id"] == idA {
			want = 20
		}
		if v := metricValue(t, m); v != want {
			t.Errorf("cpu_throttled[%s] = %v, want %v", m.Tags["container_id"], v, want)
		}
	}
	// net 族：Top-2 容器 × MaxIfaces 1 → 每容器只发 eth0。
	for _, name := range []string{MetricRxBytes, MetricTxBytes, MetricRxDropped, MetricTxDropped} {
		got := byName(m2, name)
		if len(got) != 2 {
			t.Fatalf("%s 条数 = %d, want 2（容器×接口双上限）", name, len(got))
		}
		for _, m := range got {
			if m.Tags["container_id"] != idA && m.Tags["container_id"] != idB {
				t.Errorf("%s 越界容器: %+v", name, m.Tags)
			}
			if m.Tags["name"] != "eth0" {
				t.Errorf("%s 接口截断失效: %+v", name, m.Tags)
			}
		}
	}
	// drop counter：mem 截 2 + cpu 截 2 + net 容器截 2 + 接口截 2 = 8。
	if v := metricValue(t, byName(m2, MetricSeriesDropped)[0]); v != 8 {
		t.Errorf("次轮 series_dropped = %v, want 8", v)
	}
}

// TestTask_NoContainers：非容器环境（无归属）→ 显式错误，manager 跳过，
// 不产任何容器行（宿主行不受影响）。
func TestTask_NoContainers(t *testing.T) {
	f := newV2(t)
	// 只有宿主 cgroup 目录。
	writeFile(t, filepath.Join(f.base, "system.slice", "ssh.service", "cgroup.procs"), "1\n")
	task := newTask(Options{BaseDir: f.base, ProcRoot: f.proc}, 60)
	if _, err := task.DoCollect(time.Unix(3000000, 0)); err == nil {
		t.Fatal("无容器时应返回错误")
	}
}

// TestTask_CounterReset：容器重建/计数回绕（cur < last）→ 饱和差 0，
// 绝不下溢成巨大假值。
func TestTask_CounterReset(t *testing.T) {
	f := newV2(t)
	dir := scopeDir(f.base, "burstable", idA)
	writeCPU(t, dir, 1000000000, 100, 0, 0)
	writeMem(t, dir, "4096", "")
	task := newTask(Options{BaseDir: f.base, ProcRoot: f.proc}, 60)
	ts := time.Unix(4000000, 0)
	if _, err := task.DoCollect(ts); err != nil {
		t.Fatalf("首轮: %v", err)
	}
	writeCPU(t, dir, 500, 200, 0, 0) // 重置：计数回落
	m2, err := task.DoCollect(ts.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("次轮: %v", err)
	}
	got := byName(m2, MetricCPUUsage)
	if len(got) != 1 {
		t.Fatalf("cpu_usage 条数 = %d", len(got))
	}
	if v := metricValue(t, got[0]); v != 0 {
		t.Errorf("计数重置后 cpu_usage = %v, want 0（饱和差）", v)
	}
}

// TestTask_NetWithoutProc：容器无可见进程 → 网络行缺席（不猜 netns），
// 其余族照发。
func TestTask_NetWithoutProc(t *testing.T) {
	f := newV2(t)
	dir := scopeDir(f.base, "burstable", idA)
	writeCPU(t, dir, 1000000, 100, 0, 0)
	writeMem(t, dir, "8192", "")
	// 无 cgroup.procs。
	task := newTask(Options{BaseDir: f.base, ProcRoot: f.proc}, 60)
	ts := time.Unix(5000000, 0)
	if _, err := task.DoCollect(ts); err != nil {
		t.Fatalf("首轮: %v", err)
	}
	writeCPU(t, dir, 2000000, 200, 0, 0)
	m2, err := task.DoCollect(ts.Add(10 * time.Second))
	if err != nil {
		t.Fatalf("次轮: %v", err)
	}
	if len(byName(m2, MetricRxBytes)) != 0 {
		t.Error("无进程容器不应发网络指标")
	}
	if len(byName(m2, MetricCPUUsage)) != 1 {
		t.Error("cpu 行应照发")
	}
}

// TestScan_V1DualRootMerge：v1 下 cpu,cpuacct 与 memory 两棵树按相对
// 路径合并（cpu 样本来自 cpu 树、内存来自 memory 树、procs 取 cpu 树）。
func TestScan_V1DualRootMerge(t *testing.T) {
	base := t.TempDir()
	rel := filepath.Join("kubepods", "besteffort", "pod"+uidHyphen, idB)
	cpuDir := filepath.Join(base, "cpu,cpuacct", rel)
	memDir := filepath.Join(base, "memory", rel)
	writeFile(t, filepath.Join(cpuDir, "cpu.stat"), cpuStatText(0, 10, 1, 100, false))
	writeFile(t, filepath.Join(cpuDir, "cpuacct.usage"), "2000000\n")
	writeFile(t, filepath.Join(cpuDir, "cgroup.procs"), "55\n")
	writeFile(t, filepath.Join(memDir, "memory.usage_in_bytes"), "555\n")
	writeFile(t, filepath.Join(memDir, "memory.limit_in_bytes"), "9223372036854771712\n")

	task := newTask(Options{BaseDir: base, ProcRoot: t.TempDir()}, 60)
	res := task.scan()
	if len(res.entries) != 1 {
		t.Fatalf("entries = %d, want 1: %+v", len(res.entries), res.entries)
	}
	e := res.entries[0]
	if e.cpu == nil || !e.cpu.HasUsage || e.cpu.UsageUSec != 2000 {
		t.Fatalf("cpu 样本 = %+v", e.cpu)
	}
	if e.mem == nil || !e.mem.HasUsed || e.mem.Used != 555 || e.mem.HasLimit {
		t.Fatalf("mem 样本 = %+v（无限 limit 不采信）", e.mem)
	}
	if e.procDir != cpuDir {
		t.Errorf("procDir = %q, want cpu 树 %q", e.procDir, cpuDir)
	}
	if e.attr.ContainerID != idB || e.attr.QoS != "besteffort" {
		t.Errorf("归属 = %+v", e.attr)
	}
}

// TestScan_Truncated：MaxGroups 有界扫描触顶即停（truncated 显式）。
func TestScan_Truncated(t *testing.T) {
	f := newV2(t)
	dir := scopeDir(f.base, "burstable", idA)
	writeFile(t, filepath.Join(dir, "cpu.stat"), cpuStatText(1, 1, 0, 0, true))
	task := newTask(Options{BaseDir: f.base, ProcRoot: f.proc, MaxGroups: 2}, 60)
	res := task.scan()
	if !res.truncated {
		t.Fatal("触达 MaxGroups 应标记 truncated")
	}
	if len(res.entries) != 0 {
		t.Fatalf("截断轮 entries 应为空: %+v", res.entries)
	}
}
