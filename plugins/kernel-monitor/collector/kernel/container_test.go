package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

const (
	ctestID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ctestID2  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ctestUID  = "632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71"
	ctestUIDU = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
)

func writeCgroupFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// v2CgroupBase 建 cgroup v2 fixture 根（cgroup.controllers 存在）。
func v2CgroupBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	writeCgroupFile(t, filepath.Join(base, "cgroup.controllers"), "cpu memory io pids\n")
	return base
}

// containerScope 返回 systemd 驱动的容器 cgroup 路径（v2）。
func containerScope(base, id string) string {
	return filepath.Join(base, "kubepods.slice",
		"kubepods-burstable-pod"+ctestUIDU+".slice",
		"cri-containerd-"+id+".scope")
}

func containerEnabledCfg() *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.ContainerAttribution.Enabled = true
	cfg.ContainerAttribution.TopK = 16
	cfg.ContainerAttribution.MaxGroups = 512
	cfg.ContainerAttribution.MaxDepth = 8
	return cfg
}

func metricsByPrefix(ms []*agent.Metric, prefix string) []*agent.Metric {
	var out []*agent.Metric
	for _, m := range ms {
		if len(m.Name) >= len(prefix) && m.Name[:len(prefix)] == prefix {
			out = append(out, m)
		}
	}
	return out
}

// TestMemoryEventsContainer_RowsAndTags：cgroup v2 容器行 6 标签子集
// 与容器 cgroup 直读一致；宿主行保持无标签不变。
func TestMemoryEventsContainer_RowsAndTags(t *testing.T) {
	base := v2CgroupBase(t)
	hostEvents := "low 0\nhigh 1\nmax 2\noom 0\noom_kill 1\noom_group_kill 0\n"
	hostPath := filepath.Join(t.TempDir(), "memory.events")
	writeCgroupFile(t, hostPath, hostEvents)
	dirA := containerScope(base, ctestID)
	writeCgroupFile(t, filepath.Join(dirA, "memory.events"),
		"low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 6\n")
	// 第二个容器（同 pod 另一容器）——按 cgroup 直读值分别产出。
	dirB := containerScope(base, ctestID2)
	writeCgroupFile(t, filepath.Join(dirB, "memory.events"),
		"low 7\nhigh 8\nmax 9\noom 10\noom_kill 11\noom_group_kill 12\n")

	task := NewMemoryEventsTask(containerEnabledCfg())
	task.EventsPath = hostPath
	task.ContainerBase = base
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	// 宿主行：6 条，无标签。
	host := metricsByPrefix(got, "kernel_monitor.memory_events.")
	if len(host) != len(DefaultMemoryEvents) {
		t.Fatalf("host rows = %d, want %d", len(host), len(DefaultMemoryEvents))
	}
	for _, m := range host {
		if len(m.Tags) != 0 {
			t.Errorf("host row %s must stay untagged, got %v", m.Name, m.Tags)
		}
	}
	// 容器行：2 容器 × 6 事件。
	cont := metricsByPrefix(got, "kernel_monitor.container.memory_events.")
	if len(cont) != 2*len(DefaultMemoryEvents) {
		t.Fatalf("container rows = %d, want %d", len(cont), 2*len(DefaultMemoryEvents))
	}
	type key struct{ id, event string }
	values := map[key]float64{}
	for _, m := range cont {
		id := m.Tags["container_id"]
		if id != ctestID && id != ctestID2 {
			t.Errorf("unexpected container_id %q", id)
		}
		for k, want := range map[string]string{
			"pod_uid":           ctestUID,
			"container_qos":     "burstable",
			"container_runtime": "containerd",
		} {
			if m.Tags[k] != want {
				t.Errorf("%s tag %s = %q, want %q", m.Name, k, m.Tags[k], want)
			}
		}
		if _, exists := m.Tags["container_name"]; exists {
			t.Errorf("container_name must not be fabricated")
		}
		event := m.Name[len("kernel_monitor.container.memory_events."):]
		values[key{id, event}] = *m.NumValue
	}
	if values[key{ctestID, "oom_kill"}] != 5 || values[key{ctestID, "oom_group_kill"}] != 6 {
		t.Errorf("container A values wrong: %+v", values)
	}
	if values[key{ctestID2, "oom_kill"}] != 11 || values[key{ctestID2, "low"}] != 7 {
		t.Errorf("container B values wrong: %+v", values)
	}

	// 容器退出（cgroup 目录消失）：容器行停止产出，宿主行照常。
	if err := os.RemoveAll(dirA); err != nil {
		t.Fatal(err)
	}
	got2, err := task.DoCollect(time.Unix(1700000010, 0))
	if err != nil {
		t.Fatalf("DoCollect after exit: %v", err)
	}
	cont2 := metricsByPrefix(got2, "kernel_monitor.container.memory_events.")
	if len(cont2) != len(DefaultMemoryEvents) {
		t.Fatalf("after exit container rows = %d, want %d", len(cont2), len(DefaultMemoryEvents))
	}
	for _, m := range cont2 {
		if m.Tags["container_id"] != ctestID2 {
			t.Errorf("exited container still emitted: %v", m.Tags)
		}
	}
	if len(metricsByPrefix(got2, "kernel_monitor.memory_events.")) != len(DefaultMemoryEvents) {
		t.Errorf("host rows must survive container exit")
	}
}

// TestMemoryEventsContainer_DisabledIdentical：开关默认 false——夹具里
// 有容器也不读、不产容器行，宿主输出与 ToMetrics 逐字段一致。
func TestMemoryEventsContainer_DisabledIdentical(t *testing.T) {
	base := v2CgroupBase(t)
	dir := containerScope(base, ctestID)
	writeCgroupFile(t, filepath.Join(dir, "memory.events"),
		"low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 6\n")
	hostEvents := "low 0\nhigh 1\nmax 2\noom 0\noom_kill 1\noom_group_kill 0\n"
	hostPath := filepath.Join(t.TempDir(), "memory.events")
	writeCgroupFile(t, hostPath, hostEvents)

	cfg := &config.AppConfig{} // enabled 默认 false
	task := NewMemoryEventsTask(cfg)
	task.EventsPath = hostPath
	task.ContainerBase = base // 即使指向有容器的夹具也不得读
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(metricsByPrefix(got, "kernel_monitor.container.")) != 0 {
		t.Fatalf("disabled attribution must emit no container rows")
	}
	want := task.ToMetrics(hostEvents, uint64(time.Unix(1700000000, 0).UnixNano()))
	if len(got) != len(want) {
		t.Fatalf("disabled output count = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || *got[i].NumValue != *want[i].NumValue ||
			len(got[i].Tags) != 0 {
			t.Errorf("disabled output differs at %d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

// TestMemoryEventsContainer_V1Absent：cgroup v1 不支持 memory.events 容器行
// （即使目录里出现同名文件也不伪造），宿主行照常。
func TestMemoryEventsContainer_V1Absent(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "memory", "kubepods", "besteffort",
		"pod"+ctestUID, ctestID2)
	writeCgroupFile(t, filepath.Join(dir, "memory.events"), "oom_kill 9\n")
	hostPath := filepath.Join(t.TempDir(), "memory.events")
	writeCgroupFile(t, hostPath, "oom_kill 1\n")
	task := NewMemoryEventsTask(containerEnabledCfg())
	task.EventsPath = hostPath
	task.ContainerBase = base
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(metricsByPrefix(got, "kernel_monitor.container.")) != 0 {
		t.Fatalf("cgroup v1 container memory.events must stay absent")
	}
	if len(got) == 0 {
		t.Fatal("host row must remain on cgroup v1")
	}
}

// TestMemoryEventsContainer_DiscoveryFailureKeepsHost：容器发现失败
// （根不存在）只影响容器行，宿主行照常。
func TestMemoryEventsContainer_DiscoveryFailureKeepsHost(t *testing.T) {
	hostPath := filepath.Join(t.TempDir(), "memory.events")
	writeCgroupFile(t, hostPath, "oom_kill 1\n")
	task := NewMemoryEventsTask(containerEnabledCfg())
	task.EventsPath = hostPath
	task.ContainerBase = filepath.Join(t.TempDir(), "does-not-exist")
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 1 || got[0].Name != "kernel_monitor.memory_events.oom_kill" {
		t.Fatalf("host row missing on discovery failure: %+v", got)
	}
}

// TestVmstatContainer_MappingAndMembership：memory.stat 白名单映射、
// 缺字段缺席（不伪造 0）、v1 回落键、标签对齐；禁开无容器行。
func TestVmstatContainer_MappingAndMembership(t *testing.T) {
	base := v2CgroupBase(t)
	dir := containerScope(base, ctestID)
	writeCgroupFile(t, filepath.Join(dir, "memory.stat"),
		"anon 10\nfile 20\ninactive_anon 1024\nactive_anon 2048\n"+
			"inactive_file 3072\nactive_file 4096\nunevictable 512\nshmem 256\n"+
			"slab_reclaimable 111\nslab_unreclaimable 222\npagetables 333\n"+
			"file_dirty 444\nfile_writeback 555\npgfault 6\npgmajfault 7\n"+
			"thp_fault_alloc 8\ninactive_anon_extra 999\n")
	hostPath := filepath.Join(t.TempDir(), "vmstat")
	writeCgroupFile(t, hostPath, "nr_free_pages 100\nnr_inactive_anon 200\n")

	task := NewVmstatTask(containerEnabledCfg())
	task.ProcPath = hostPath
	task.ContainerBase = base
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	// 宿主行：默认白名单里存在的字段 2 条，无标签。
	host := metricsByPrefix(got, "kernel_monitor.vmstat.")
	if len(host) != 2 {
		t.Fatalf("host rows = %d, want 2", len(host))
	}
	// 容器行：映射全集 14 条（fixture 全有）。
	cont := metricsByPrefix(got, "kernel_monitor.container.vmstat.")
	if len(cont) != len(ContainerVmstatMappings) {
		t.Fatalf("container rows = %d, want %d", len(cont), len(ContainerVmstatMappings))
	}
	byName := map[string]*agent.Metric{}
	for _, m := range cont {
		byName[m.Name] = m
		if m.Tags["container_id"] != ctestID || m.Tags["container_qos"] != "burstable" {
			t.Errorf("container tags wrong: %v", m.Tags)
		}
	}
	for name, want := range map[string]float64{
		"kernel_monitor.container.vmstat.nr_inactive_anon": 1024,
		"kernel_monitor.container.vmstat.nr_active_anon":   2048,
		"kernel_monitor.container.vmstat.nr_page_table":    333,
		"kernel_monitor.container.vmstat.nr_dirty":         444,
		"kernel_monitor.container.vmstat.nr_writeback":     555,
		"kernel_monitor.container.vmstat.pgfault":          6,
		"kernel_monitor.container.vmstat.pgmajfault":       7,
		"kernel_monitor.container.vmstat.thp_fault_alloc":  8,
	} {
		if m := byName[name]; m == nil || *m.NumValue != want {
			t.Errorf("%s = %+v, want %v", name, m, want)
		}
	}
	// memory.stat 没有的字段（nr_free_pages/nr_mlock/pswpin 等）不伪造。
	for _, absent := range []string{
		"kernel_monitor.container.vmstat.nr_free_pages",
		"kernel_monitor.container.vmstat.nr_mlock",
		"kernel_monitor.container.vmstat.pswpin",
		"kernel_monitor.container.vmstat.pgsteal_kswapd",
	} {
		if byName[absent] != nil {
			t.Errorf("%s must be absent (no memory.stat mapping)", absent)
		}
	}

	// 关闭开关：无容器行，宿主输出不变。
	cfgOff := &config.AppConfig{}
	taskOff := NewVmstatTask(cfgOff)
	taskOff.ProcPath = hostPath
	taskOff.ContainerBase = base
	off, err := taskOff.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("off DoCollect: %v", err)
	}
	if len(metricsByPrefix(off, "kernel_monitor.container.")) != 0 {
		t.Fatal("disabled attribution must emit no container vmstat rows")
	}
	if len(metricsByPrefix(off, "kernel_monitor.vmstat.")) != 2 {
		t.Fatalf("disabled host rows wrong: %+v", off)
	}
}

// TestVmstatContainer_V1FallbackKeys：cgroup v1 memory.stat 目录经
// memory 根发现，旧键 dirty/writeback 回落命中。
func TestVmstatContainer_V1FallbackKeys(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "memory", "kubepods", "besteffort",
		"pod"+ctestUID, ctestID2)
	writeCgroupFile(t, filepath.Join(dir, "memory.stat"),
		"inactive_anon 100\ndirty 11\nwriteback 22\n")
	hostPath := filepath.Join(t.TempDir(), "vmstat")
	writeCgroupFile(t, hostPath, "nr_free_pages 1\n")
	task := NewVmstatTask(containerEnabledCfg())
	task.ProcPath = hostPath
	task.ContainerBase = base
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byName := map[string]float64{}
	for _, m := range got {
		if len(m.Tags) > 0 && m.Tags["container_id"] == ctestID2 {
			byName[m.Name] = *m.NumValue
		}
	}
	if byName["kernel_monitor.container.vmstat.nr_dirty"] != 11 ||
		byName["kernel_monitor.container.vmstat.nr_writeback"] != 22 ||
		byName["kernel_monitor.container.vmstat.nr_inactive_anon"] != 100 {
		t.Fatalf("v1 fallback mapping = %v", byName)
	}
}

// TestPressureContainer_RowsAndSwitches：容器级 PSI 行仅在 pressure 开启
// 且 container_attribution 开启时产出；cpu 无 full 行不伪造。
func TestPressureContainer_RowsAndSwitches(t *testing.T) {
	hostDir := fixturePSIDir(t)
	base := v2CgroupBase(t)
	dir := containerScope(base, ctestID)
	writeCgroupFile(t, filepath.Join(dir, "cpu.pressure"),
		"some avg10=0.10 avg300=1.50 avg_total=1230000.00\n")
	writeCgroupFile(t, filepath.Join(dir, "memory.pressure"),
		"some avg10=0.00 avg300=2.25 avg_total=987654.00\nfull avg10=0.00 avg300=0.75 avg_total=111111.00\n")
	writeCgroupFile(t, filepath.Join(dir, "io.pressure"),
		"some avg10=3.40 avg300=0.20 avg_total=555555.00\nfull avg10=1.10 avg300=0.05 avg_total=22222.00\n")

	cfg := containerEnabledCfg()
	cfg.Pressure.Enabled = true
	cfg.Pressure.Interval = 10
	task := NewPressureTask(cfg)
	task.PressureDir = hostDir
	task.ContainerBase = base
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	cont := metricsByPrefix(got, "kernel_monitor.container.pressure.")
	if len(cont) != 15 {
		t.Fatalf("container PSI rows = %d, want 15", len(cont))
	}
	for _, m := range cont {
		if m.Tags["container_id"] != ctestID {
			t.Errorf("container PSI tags wrong: %v", m.Tags)
		}
		if m.Name == "kernel_monitor.container.pressure.cpu.full.avg10" {
			t.Errorf("cpu.full must stay absent")
		}
	}
	host := metricsByPrefix(got, "kernel_monitor.pressure.")
	if len(host) != 15 {
		t.Fatalf("host PSI rows = %d, want 15", len(host))
	}
	for _, m := range host {
		if len(m.Tags) != 0 {
			t.Errorf("host PSI row must stay untagged: %+v", m)
		}
	}

	// container_attribution 关闭：宿主 PSI 照常，容器行缺席。
	offCfg := &config.AppConfig{}
	offCfg.Pressure.Enabled = true
	offCfg.Pressure.Interval = 10
	offTask := NewPressureTask(offCfg)
	offTask.PressureDir = hostDir
	offTask.ContainerBase = base
	off, err := offTask.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("off DoCollect: %v", err)
	}
	if len(metricsByPrefix(off, "kernel_monitor.container.pressure.")) != 0 {
		t.Fatal("disabled attribution must emit no container PSI rows")
	}
	if len(metricsByPrefix(off, "kernel_monitor.pressure.")) != 15 {
		t.Fatal("host PSI rows must remain unchanged")
	}
}
