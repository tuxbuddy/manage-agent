package collector

import (
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// fakeTask 是可注入 Manager 的假采集任务：产出固定指标 / 错误。
type fakeTask struct {
	task.BaseTask
	metrics []*agent.Metric
	err     error
}

func (f *fakeTask) DoCollect(time.Time) ([]*agent.Metric, error) { return f.metrics, f.err }

// newFilterManager 构造只含 fake 任务、带指定过滤配置的 Manager。
func newFilterManager(t *testing.T, filters map[string]matcher.FilterSpec, ft *fakeTask) *Manager {
	t.Helper()
	return &Manager{
		cfg:   &config.AppConfig{},
		Tasks: []task.ITask{ft},
		filters: matcher.NewSpecCache(filters, func(name string, err error) {
			t.Logf("filter config error for %s: %v", name, err)
		}),
	}
}

func metric(name string) *agent.Metric {
	v := 1.0
	return &agent.Metric{Name: name, NumValue: &v}
}

// TestManager_Collect_AppliesFilter 验证 include/exclude 过滤按任务名生效：
// 白名单只保留命中项，黑名单裁掉命中项，未配置过滤的任务原样保留。
func TestManager_Collect_AppliesFilter(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "mem_info", Interval: 1},
		metrics: []*agent.Metric{
			metric("mem_used"), metric("mem_used_app"), metric("secret_metric"),
		},
	}
	cfg := makeCfg()
	cfg.Filters = map[string]matcher.FilterSpec{
		"mem_info": {Included: []string{`^mem_`}, Excluded: []string{`_app$`}},
	}
	mgr := &Manager{
		cfg:   cfg,
		Tasks: []task.ITask{ft},
		filters: matcher.NewSpecCache(cfg.Filters, func(name string, err error) {
			t.Fatalf("unexpected filter compile error for %s: %v", name, err)
		}),
	}

	got := mgr.Collect()
	names := map[string]bool{}
	for _, m := range got {
		names[m.Name] = true
	}
	if !names["mem_used"] {
		t.Errorf("mem_used should pass include filter, got %v", names)
	}
	if names["mem_used_app"] {
		t.Errorf("mem_used_app should be dropped by exclude (exclude wins), got %v", names)
	}
	if names["secret_metric"] {
		t.Errorf("secret_metric should be dropped by include whitelist, got %v", names)
	}
}

// isSelfObs 判断是否为采集器自观测三件套（#75）——断言任务指标时需排除。
func isSelfObs(name string) bool {
	switch name {
	case MetricCollectorDuration, MetricCollectorSuccess, MetricCollectorError:
		return true
	}
	return false
}

// taskMetrics 过滤出自观测之外的任务产出指标。
func taskMetrics(metrics []*agent.Metric) []*agent.Metric {
	var out []*agent.Metric
	for _, m := range metrics {
		if !isSelfObs(m.Name) {
			out = append(out, m)
		}
	}
	return out
}

// TestManager_Collect_NoFilterConfigKeepsAll 未配置过滤时全量保留（既有行为不变）。
func TestManager_Collect_NoFilterConfigKeepsAll(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "net_flow", Interval: 1},
		metrics:  []*agent.Metric{metric("rx_bytes"), metric("tx_bytes")},
	}
	mgr := newFilterManager(t, nil, ft)
	got := taskMetrics(mgr.Collect())
	if len(got) != 2 {
		t.Errorf("expected 2 metrics without filter, got %d", len(got))
	}
}

// TestManager_Collect_InvalidFilterFailsOpen 坏正则 fail-open：
// 不阻塞采集，该任务全量保留，仅记录回调错误。
func TestManager_Collect_InvalidFilterFailsOpen(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "disk_df", Interval: 1},
		metrics:  []*agent.Metric{metric("disk_usage")},
	}
	var errs int
	mgr := &Manager{
		cfg:   &config.AppConfig{},
		Tasks: []task.ITask{ft},
		filters: matcher.NewSpecCache(map[string]matcher.FilterSpec{
			"disk_df": {Included: []string{"["}},
		}, func(string, error) { errs++ }),
	}
	got := taskMetrics(mgr.Collect())
	if len(got) != 1 {
		t.Errorf("fail-open should keep all metrics, got %d", len(got))
	}
	if errs != 1 {
		t.Errorf("expected 1 OnError callback, got %d", errs)
	}
}
