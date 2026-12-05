package main

import (
	"fmt"
	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sdk"
	"time"
)

func main() {
	// 组装指标数据
	strData := "hello world"
	numData := 1.234
	metricsData := &agent.MetricsData{
		Groups: []*agent.MetricGroup{
			&agent.MetricGroup{
				Name: "heartbeat group",
				Metrics: []*agent.Metric{
					&agent.Metric{
						Name:     "str-metric",
						TsNs:     uint64(time.Now().UnixNano()),
						StrValue: &strData,
					},
					&agent.Metric{
						Name:     "num-metric",
						NumValue: &numData,
					},
				},
			},
		},
	}
	err := sdk.PushMetricsData("sample", "v0.0.1", map[string]string{
		"attr1": "value1",
		"attr2": "value2",
	}, metricsData)
	if err != nil {
		fmt.Printf("failed to push metrics data, error: %v\n", err)
		return
	}
}
