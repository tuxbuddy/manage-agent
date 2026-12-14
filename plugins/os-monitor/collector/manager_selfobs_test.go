package collector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// selfObsByName 把一轮 Collect 产出的自观测样本按指标名归拢（collector 标签
// 断言在调用处做）。
func selfObsByName(t *testing.T, metrics []*agent.Metric, collector string) map[string]*agent.Metric {
	t.Helper()
	got := map[string]*agent.Metric{}
	for _, m := range metrics {
		switch m.Name {
		case MetricCollectorDuration, MetricCollectorSuccess, MetricCollectorError:
			if m.Tags["collector"] != collector {
				t.Errorf("%s collector tag = %q, want %q", m.Name, m.Tags["collector"], collector)
			}
			if _, dup := got[m.Name]; dup {
				t.Errorf("duplicate self-obs sample %s", m.Name)
			}
			got[m.Name] = m
		}
	}
	return got
}

// TestCollectorSelfObs_Success 成功路径：输出 duration + success=1，
// 不输出 error 样本（scrape 失败可见性的正交面）。
func TestCollectorSelfObs_Success(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "mem_info", Interval: 1},
		metrics:  []*agent.Metric{metric("mem_used")},
	}
	mgr := &Manager{
		cfg:     &config.AppConfig{},
		Tasks:   []task.ITask{ft},
		filters: matcher.NewSpecCache(nil, nil),
	}

	got := selfObsByName(t, mgr.Collect(), "mem_info")

	dur, ok := got[MetricCollectorDuration]
	if !ok {
		t.Fatalf("missing %s on success path", MetricCollectorDuration)
	}
	if dur.NumValue == nil || *dur.NumValue < 0 {
		t.Errorf("duration should be >= 0, got %v", dur.NumValue)
	}
	suc, ok := got[MetricCollectorSuccess]
	if !ok || suc.NumValue == nil || *suc.NumValue != 1 {
		t.Errorf("success should be 1, got %+v", suc)
	}
	if _, ok := got[MetricCollectorError]; ok {
		t.Errorf("error sample should be absent on success path")
	}
}

// TestCollectorSelfObs_Failure 失败路径：success=0 + error 文本样本，
// 采集器错误不再只是日志里的「没数据」。
func TestCollectorSelfObs_Failure(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "net_flow", Interval: 1},
		err:      fmt.Errorf("read /proc/net/dev: EACCES"),
	}
	mgr := &Manager{
		cfg:     &config.AppConfig{},
		Tasks:   []task.ITask{ft},
		filters: matcher.NewSpecCache(nil, nil),
	}

	got := selfObsByName(t, mgr.Collect(), "net_flow")

	suc, ok := got[MetricCollectorSuccess]
	if !ok || suc.NumValue == nil || *suc.NumValue != 0 {
		t.Errorf("success should be 0 on failure, got %+v", suc)
	}
	em, ok := got[MetricCollectorError]
	if !ok || em.StrValue == nil {
		t.Fatalf("missing %s with StrValue on failure path", MetricCollectorError)
	}
	if !strings.Contains(*em.StrValue, "EACCES") {
		t.Errorf("error text = %q, want contains EACCES", *em.StrValue)
	}
	if em.NumValue != nil {
		t.Errorf("error sample should be string-valued, got NumValue")
	}
	if _, ok := got[MetricCollectorDuration]; !ok {
		t.Errorf("duration should be recorded even on failure")
	}
}

// TestCollectorSelfObs_ExemptFromFilter 自观测三件套不受 filters 裁剪：
// 即便把该采集器指标全裁掉，采集器健康面依然可见（否则坏采集器彻底隐身）。
func TestCollectorSelfObs_ExemptFromFilter(t *testing.T) {
	ft := &fakeTask{
		BaseTask: task.BaseTask{Name: "disk_df", Interval: 1},
		metrics:  []*agent.Metric{metric("disk_usage"), metric("other_metric")},
	}
	cfg := makeCfg()
	cfg.Filters = map[string]matcher.FilterSpec{
		// 白名单只留 other_metric → disk_usage 被裁；自观测不受影响
		"disk_df": {Included: []string{`^other_metric$`}},
	}
	mgr := &Manager{
		cfg:   cfg,
		Tasks: []task.ITask{ft},
		filters: matcher.NewSpecCache(cfg.Filters, func(name string, err error) {
			t.Fatalf("unexpected filter compile error for %s: %v", name, err)
		}),
	}

	got := mgr.Collect()
	kept := map[string]bool{}
	for _, m := range got {
		kept[m.Name] = true
	}
	if kept["disk_usage"] {
		t.Errorf("disk_usage should be filtered out, got %v", kept)
	}
	if !kept["other_metric"] {
		t.Errorf("other_metric should pass filter, got %v", kept)
	}
	for _, name := range []string{MetricCollectorDuration, MetricCollectorSuccess} {
		if !kept[name] {
			t.Errorf("self-obs %s must bypass filter, got %v", name, kept)
		}
	}
}

// TestCollectorSelfObs_EmitsOnEachTriggeredTask 每个到时任务各出一套
// 自观测样本，collector 标签按任务名区分（有界枚举 = 任务数）。
func TestCollectorSelfObs_EmitsOnEachTriggeredTask(t *testing.T) {
	mgr := &Manager{
		cfg: &config.AppConfig{},
		Tasks: []task.ITask{
			&fakeTask{BaseTask: task.BaseTask{Name: "load_avg", Interval: 1}, metrics: []*agent.Metric{metric("cpu_load")}},
			&fakeTask{BaseTask: task.BaseTask{Name: "mem_info", Interval: 1}, metrics: []*agent.Metric{metric("mem_used")}},
			// 未到触发时间的任务不应产出任何样本
			&fakeTask{BaseTask: task.BaseTask{Name: "idle_task", Interval: 3600, LastRunTime: time.Now()}, metrics: []*agent.Metric{metric("x")}},
		},
		filters: matcher.NewSpecCache(nil, nil),
	}

	got := mgr.Collect()
	perCollector := map[string]int{}
	for _, m := range got {
		if m.Name == MetricCollectorDuration {
			perCollector[m.Tags["collector"]]++
		}
	}
	if perCollector["load_avg"] != 1 || perCollector["mem_info"] != 1 {
		t.Errorf("expected one duration sample per triggered task, got %v", perCollector)
	}
	if perCollector["idle_task"] != 0 {
		t.Errorf("non-triggered task must not emit self-obs, got %v", perCollector)
	}
}
