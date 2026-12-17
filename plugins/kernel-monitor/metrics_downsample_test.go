package main

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

func TestLatestMetricsBySeriesKeepsNewestPerSeries(t *testing.T) {
	oldDisk := &agent.Metric{Name: "disk_usage", TsNs: 100, Tags: map[string]string{"name": "/dev/vda1"}}
	newDisk := &agent.Metric{Name: "disk_usage", TsNs: 200, Tags: map[string]string{"name": "/dev/vda1"}}
	otherDisk := &agent.Metric{Name: "disk_usage", TsNs: 150, Tags: map[string]string{"name": "/dev/vda2"}}
	cpuOld := &agent.Metric{Name: "cpu_usage", TsNs: 100, Tags: map[string]string{"cpu_id": "all"}}
	cpuNew := &agent.Metric{Name: "cpu_usage", TsNs: 300, Tags: map[string]string{"cpu_id": "all"}}
	out := latestMetricsBySeries([]*agent.Metric{oldDisk, newDisk, otherDisk, cpuOld, cpuNew, nil})
	if len(out) != 3 {
		t.Fatalf("len(out)=%d, want 3: %+v", len(out), out)
	}
	got := map[string]uint64{}
	for _, m := range out {
		key := m.Name + "|" + m.Tags["name"] + "|" + m.Tags["cpu_id"]
		got[key] = m.TsNs
	}
	if got["disk_usage|/dev/vda1|"] != 200 || got["disk_usage|/dev/vda2|"] != 150 || got["cpu_usage||all"] != 300 {
		t.Fatalf("unexpected newest values: %+v", got)
	}
}

func TestLatestMetricsBySeriesEmpty(t *testing.T) {
	if out := latestMetricsBySeries(nil); out != nil {
		t.Fatalf("nil input should return nil, got %+v", out)
	}
	if out := latestMetricsBySeries([]*agent.Metric{nil}); len(out) != 0 {
		t.Fatalf("all-nil input should be empty, got %+v", out)
	}
}
