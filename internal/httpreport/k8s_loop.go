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
	"os"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/k8sreport"
)

// minK8sReportInterval 上报周期下限（防止配置误写成秒级打爆控制面）。
const minK8sReportInterval = 30 * time.Second

// k8sUnsupportedBackoff 是「CRI + Node API 双 unsupported」节点的上报退避
// 周期（#122）：非 K8s 节点此前每 5 分钟上报一份结构化 unsupported
// （0.2 req/min/节点纯浪费）。首轮如实上报一次，之后退避到小时级；
// 期间循环仍按常规周期空转，但只做本地 stat 探测（零请求、零采集），
// socket 出现或退避到期才恢复全量上报。抽成变量便于测试注入。
var k8sUnsupportedBackoff = time.Hour

// criSocketPresent 本地 stat 探测 CRI socket 是否存在（零请求）。
func criSocketPresent(cfg config.K8sConfig) bool {
	socket := cfg.CRISocket
	if socket == "" {
		socket = k8sreport.DetectSocket(nil)
	}
	if socket == "" {
		return false
	}
	fi, err := os.Stat(socket)
	return err == nil && fi != nil && !fi.IsDir()
}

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
	runK8sLoopWithInterval(ctx, client, agentID, k8sCfg, interval, log)
}

// runK8sLoopWithInterval 是可注入周期的变体（测试用）。
func runK8sLoopWithInterval(ctx context.Context, client *Client, agentID func() uint64,
	k8sCfg config.K8sConfig, interval time.Duration, log logx.Logger,
) {
	backoff := false
	var lastReport time.Time
	for {
		if ctx.Err() != nil {
			return
		}
		shouldReport := true
		if backoff {
			// 退避态（#122）：到点、或本地探测到 CRI socket 出现时才恢复
			// 全量上报；其余轮次零采集零请求。
			shouldReport = time.Since(lastReport) >= k8sUnsupportedBackoff ||
				criSocketPresent(k8sCfg)
		}
		if id := agentID(); id != 0 && shouldReport {
			report := k8sreport.Collect(ctx, k8sCfg)
			if err := client.ReportK8sResources(ctx, id, report); err != nil {
				if ctx.Err() == nil {
					log.Warn("upload k8s resources failed; will retry next tick",
						logx.ErrKey, err)
				}
			} else {
				lastReport = time.Now()
				log.Info("k8s resources uploaded",
					"containers", len(report.Containers),
					"containers_supported", report.Status.ContainersSupported,
					"containers_reason", report.Status.ContainersReason,
					"node_api", report.Status.NodeSupported,
					"node_reason", report.Status.NodeReason)
				// 双 unsupported：进入退避（#122）；任一项恢复支持即回常规节奏。
				fullyUnsupported := !report.Status.ContainersSupported && !report.Status.NodeSupported
				if fullyUnsupported && !backoff {
					backoff = true
					log.Info("k8s metadata unsupported on this node; backing off reports",
						"interval", k8sUnsupportedBackoff)
				} else if !fullyUnsupported {
					backoff = false
				}
			}
		}
		if !sleepAfter(ctx, jitterInterval(interval)) {
			return
		}
	}
}
