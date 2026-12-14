package httpreport

// k8s_loop.go K8s 元数据采集上报环（manage-service#40）：
//
//   - 与 inventory 同构的「采集 → POST 替换」节奏（节点侧只读采集，
//     无凭据回传）；周期缺省 300s（config.k8s.report_interval_sec）；
//   - 采集逐项降级（CRI 缺失 / Node API 未配置 → 结构化 unsupported），
//     每轮总有可上报的快照，不因单项缺失中断；
//   - 上报失败只告警（下轮重采重报；快照是全量替换语义，无状态需要
//     对账）。
//
// 门控：config.k8s.enabled（缺省开）；appCfg 为 nil（测试/裁剪构建）跳过。

import (
	"context"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/k8sreport"
)

// minK8sReportInterval 上报周期下限（防止配置误写成秒级打爆控制面）。
const minK8sReportInterval = 30 * time.Second

// runK8sLoop 构造采集器并进入上报环（生产入口，runner 按 k8s.enabled 装配）。
func runK8sLoop(ctx context.Context, client *Client, agentID func() uint64,
	appCfg *config.Config, log logx.Logger,
) {
	if appCfg == nil {
		return
	}
	k8sCfg := appCfg.K8s
	interval := time.Duration(k8sCfg.ReportIntervalSec) * time.Second
	if interval < minK8sReportInterval {
		interval = minK8sReportInterval
	}
	reportOnce := func() {
		id := agentID()
		if id == 0 {
			return
		}
		report := k8sreport.Collect(ctx, k8sCfg)
		if err := client.ReportK8sResources(ctx, id, report); err != nil {
			if ctx.Err() == nil {
				log.Warn("upload k8s resources failed; will retry next tick",
					logx.ErrKey, err)
			}
			return
		}
		log.Info("k8s resources uploaded",
			"containers", len(report.Containers),
			"containers_supported", report.Status.ContainersSupported,
			"containers_reason", report.Status.ContainersReason,
			"node_api", report.Status.NodeSupported,
			"node_reason", report.Status.NodeReason)
	}
	reportOnce()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reportOnce()
		}
	}
}
