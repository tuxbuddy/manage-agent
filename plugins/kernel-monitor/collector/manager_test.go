package collector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// fakeTask 是可注入 Manager 的假采集任务。
type fakeTask struct {
	task.BaseTask
	metrics []*agent.Metric
	err     error
}

func (f *fakeTask) DoCollect(time.Time) ([]*agent.Metric, error) { return f.metrics, f.err }

func makeCfg() *config.AppConfig { return &config.AppConfig{} }

func TestNewManager_AllDisabled(t *testing.T) {
	mgr := NewManager(makeCfg())
	if len(mgr.Tasks) != 0 {
		t.Errorf("expected 0 tasks with zero intervals, got %d", len(mgr.Tasks))
	}
}

func TestNewManager_AllEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Kernel.Vmstat.Interval = 10
	cfg.Kernel.Buddyinfo.Interval = 30
	cfg.Kernel.MemoryEvents.Interval = 30
	cfg.Net.Sockstat.Interval = 10
	cfg.Net.Netstat.Interval = 30
	cfg.Net.TcpMemory.Interval = 10
	cfg.IO.Interval = 30

	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 7 {
		t.Fatalf("expected 7 tasks, got %d", len(mgr.Tasks))
	}
	names := map[string]bool{}
	for _, tk := range mgr.Tasks {
		names[tk.GetName()] = true
	}
	for _, want := range []string{
		"vmstat", "buddyinfo", "memory_events",
		"sockstat", "netstat", "tcp_memory", "io_control",
	} {
		if !names[want] {
			t.Errorf("missing task %q", want)
		}
	}
}

func TestNewManager_SelectiveEnable(t *testing.T) {
	cfg := makeCfg()
	cfg.Kernel.Vmstat.Interval = 10
	cfg.IO.Interval = 30
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 2 {
		t.Errorf("expected 2 tasks, got %d", len(mgr.Tasks))
	}
}

// TestNewManager_NetExtDefaultOff 网络设备深度补面（#85）四个 collector
// 默认关：即使配置了 interval 也不注册任务（enabled=false → 零读文件零序列）。
func TestNewManager_NetExtDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Net.Conntrack.Interval = 10
	cfg.Net.Qdisc.Interval = 10
	cfg.Net.HwDrop.Interval = 10
	cfg.Net.RdmaLink.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register net ext tasks, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_TimexDefaultOff #87 timex 默认关：配置了 interval 也不注册
// 任务（enabled=false → 零 adjtimex 调用零序列）。
func TestNewManager_TimexDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Timex.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register timex task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_TimexEnabled enabled+interval 才注册。
func TestNewManager_TimexEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Timex.Enabled = true
	cfg.Timex.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 || mgr.Tasks[0].GetName() != "timex" {
		t.Fatalf("expected exactly [timex], got %v", mgr.Tasks)
	}
}

// TestNewManager_CpufreqDefaultOff #91 cpufreq 默认关：配置了 interval 也
// 不注册任务（enabled=false → 零读 sysfs 零序列）。
func TestNewManager_CpufreqDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Cpufreq.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register cpufreq task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_TimexCpufreqSelectiveEnable #87/#91 各自独立开关。
func TestNewManager_TimexCpufreqSelectiveEnable(t *testing.T) {
	cfg := makeCfg()
	cfg.Timex.Enabled = true
	cfg.Timex.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 {
		t.Fatalf("only timex should register, got %d", len(mgr.Tasks))
	}
	cfg.Cpufreq.Enabled = true
	cfg.Cpufreq.Interval = 10
	mgr = NewManager(cfg)
	if len(mgr.Tasks) != 2 {
		t.Fatalf("expected [timex cpufreq], got %d", len(mgr.Tasks))
	}
	names := map[string]bool{}
	for _, tk := range mgr.Tasks {
		names[tk.GetName()] = true
	}
	if !names["timex"] || !names["cpufreq"] {
		t.Fatalf("missing task: %v", names)
	}
}

// TestNewManager_HostBasicsDefaultOff #93 host_basics 默认关：配置了 interval
// 也不注册任务（enabled=false → 零读文件零序列）。
func TestNewManager_HostBasicsDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.HostBasics.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register host_basics task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_HostBasicsEnabled enabled+interval 才注册。
func TestNewManager_HostBasicsEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.HostBasics.Enabled = true
	cfg.HostBasics.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 || mgr.Tasks[0].GetName() != "host_basics" {
		t.Fatalf("expected exactly [host_basics], got %v", mgr.Tasks)
	}
}

// TestNewManager_NumaDefaultOff #94 numa 默认关：配置了 interval 也不注册
// 任务（enabled=false → 零读 sysfs/procfs 零序列）。
func TestNewManager_NumaDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Numa.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register numa task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_NumaEnabled enabled+interval 才注册。
func TestNewManager_NumaEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Numa.Enabled = true
	cfg.Numa.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 || mgr.Tasks[0].GetName() != "numa" {
		t.Fatalf("expected exactly [numa], got %v", mgr.Tasks)
	}
}

// TestNewManager_SoftnetDefaultOff #90 softnet 默认关：配置了 interval 也不
// 注册任务（enabled=false → 零读 proc 文件零序列）。
func TestNewManager_SoftnetDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Softnet.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register softnet task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_SoftnetEnabled enabled+interval 才注册。
func TestNewManager_SoftnetEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Softnet.Enabled = true
	cfg.Softnet.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 || mgr.Tasks[0].GetName() != "softnet" {
		t.Fatalf("expected exactly [softnet], got %v", mgr.Tasks)
	}
}

// TestNewManager_DelayacctDefaultOff #86 delayacct 默认关：配置了 interval
// 也不注册任务（enabled=false → 不建 netlink、不遍历任务、零序列）。
func TestNewManager_DelayacctDefaultOff(t *testing.T) {
	cfg := makeCfg()
	cfg.Delayacct.Interval = 15
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 0 {
		t.Fatalf("enabled=false must not register delayacct task, got %d", len(mgr.Tasks))
	}
	if got := mgr.Collect(); len(got) != 0 {
		t.Fatalf("enabled=false must yield zero metrics, got %d", len(got))
	}
}

// TestNewManager_DelayacctEnabled enabled+interval 才注册。
func TestNewManager_DelayacctEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Delayacct.Enabled = true
	cfg.Delayacct.Interval = 15
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 1 || mgr.Tasks[0].GetName() != "delayacct" {
		t.Fatalf("expected exactly [delayacct], got %v", mgr.Tasks)
	}
}

// TestNewManager_NetExtSelectiveEnable 每个补面独立开关（只开哪个注册哪个）。
func TestNewManager_NetExtSelectiveEnable(t *testing.T) {
	cfg := makeCfg()
	cfg.Net.Conntrack.Enabled = true
	cfg.Net.Conntrack.Interval = 10
	cfg.Net.Qdisc.Enabled = true
	cfg.Net.Qdisc.Interval = 10
	cfg.Net.HwDrop.Enabled = true
	cfg.Net.HwDrop.Interval = 10
	cfg.Net.RdmaLink.Enabled = true
	cfg.Net.RdmaLink.Interval = 10
	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 4 {
		t.Fatalf("expected 4 net ext tasks, got %d", len(mgr.Tasks))
	}
	names := map[string]bool{}
	for _, tk := range mgr.Tasks {
		names[tk.GetName()] = true
	}
	for _, want := range []string{"conntrack", "qdisc", "netdev_hw", "rdma_link"} {
		if !names[want] {
			t.Errorf("missing task %q", want)
		}
	}
	// 关掉一个：其余不受影响。
	cfg.Net.Qdisc.Enabled = false
	mgr = NewManager(cfg)
	if len(mgr.Tasks) != 3 {
		t.Fatalf("expected 3 tasks after disabling qdisc, got %d", len(mgr.Tasks))
	}
}

// TestManager_Collect_SuccessSelfObs 成功路径：duration + success=1，无 error。
func TestManager_Collect_SuccessSelfObs(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "vmstat", Interval: 1},
		metrics:  []*agent.Metric{{Name: "kernel_monitor.vmstat.nr_free_pages"}},
	}
	mgr := &Manager{cfg: makeCfg(), Tasks: []task.ITask{ft}}

	got := selfObsByName(t, mgr.Collect(), "vmstat")
	if d, ok := got[MetricCollectorDuration]; !ok || d.NumValue == nil || *d.NumValue < 0 {
		t.Errorf("duration missing/negative: %+v", d)
	}
	if s, ok := got[MetricCollectorSuccess]; !ok || s.NumValue == nil || *s.NumValue != 1 {
		t.Errorf("success should be 1: %+v", s)
	}
	if _, ok := got[MetricCollectorError]; ok {
		t.Errorf("no error sample expected on success")
	}
}

// TestManager_Collect_FailureSelfObs 失败路径（如数据源缺失 unsupported）：
// success=0 + error 文本 + duration 仍在。
func TestManager_Collect_FailureSelfObs(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "io_control", Interval: 1},
		err:      fmt.Errorf("io unsupported: no cgroup io controller files"),
	}
	mgr := &Manager{cfg: makeCfg(), Tasks: []task.ITask{ft}}

	got := selfObsByName(t, mgr.Collect(), "io_control")
	if s, ok := got[MetricCollectorSuccess]; !ok || *s.NumValue != 0 {
		t.Errorf("success should be 0: %+v", s)
	}
	em, ok := got[MetricCollectorError]
	if !ok || em.StrValue == nil || !strings.Contains(*em.StrValue, "unsupported") {
		t.Errorf("error sample should carry unsupported text: %+v", em)
	}
	if _, ok := got[MetricCollectorDuration]; !ok {
		t.Errorf("duration should be recorded on failure")
	}
}

// TestManager_Collect_TaskFailureIsolated 单任务失败不影响其他任务的产出。
func TestManager_Collect_TaskFailureIsolated(t *testing.T) {
	bad := &fakeTask{
		BaseTask: task.BaseTask{Name: "memory_events", Interval: 1},
		err:      fmt.Errorf("unsupported"),
	}
	good := &fakeTask{
		BaseTask: task.BaseTask{Name: "sockstat", Interval: 1},
		metrics:  []*agent.Metric{{Name: "kernel_monitor.sockstat.tcp.inuse"}},
	}
	mgr := &Manager{cfg: makeCfg(), Tasks: []task.ITask{bad, good}}

	got := mgr.Collect()
	var goodOK, badSeen bool
	for _, m := range got {
		switch m.Name {
		case "kernel_monitor.sockstat.tcp.inuse":
			goodOK = true
		case MetricCollectorSuccess:
			if m.Tags["collector"] == "memory_events" && *m.NumValue == 0 {
				badSeen = true
			}
		}
	}
	if !goodOK {
		t.Errorf("good task output missing")
	}
	if !badSeen {
		t.Errorf("bad task failure not visible in self-obs")
	}
}

// selfObsByName 把自观测样本按指标名归拢并校验 collector 标签。
func selfObsByName(t *testing.T, metrics []*agent.Metric, collector string) map[string]*agent.Metric {
	t.Helper()
	got := map[string]*agent.Metric{}
	for _, m := range metrics {
		switch m.Name {
		case MetricCollectorDuration, MetricCollectorSuccess, MetricCollectorError:
			if m.Tags["collector"] != collector {
				t.Errorf("%s collector tag = %q, want %q", m.Name, m.Tags["collector"], collector)
			}
			got[m.Name] = m
		}
	}
	return got
}
