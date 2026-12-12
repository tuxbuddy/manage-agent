package httpreport

import (
	"context"
	"os"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// exitProcess 便于测试替换。
var exitProcess = func(code int) { os.Exit(code) }

func runOpsLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, dataDir string, log logx.Logger, plugins PluginController,
	pol *policy.Engine,
) {
	interval := time.Duration(cfg.OpsPollIntervalSec) * time.Second
	if interval < 3*time.Second {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	poll := func() {
		id := agentID()
		if id == 0 {
			return
		}
		tasks, err := client.OpsTasks(ctx, id, 5)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("pull ops tasks failed", logx.ErrKey, err)
			}
			return
		}
		for _, task := range tasks {
			report, restart := executeOpsTask(ctx, cfg, dataDir, task, client, id, log, plugins, pol)
			if err := reportWithRetry(ctx, client, id, task.TargetID, report); err != nil {
				log.Warn("report ops result failed", "target_id", task.TargetID, logx.ErrKey, err)
			}
			if restart {
				log.Info("restarting agent after ops task", "target_id", task.TargetID)
				time.Sleep(500 * time.Millisecond)
				exitProcess(0)
				return
			}
		}
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

func reportWithRetry(ctx context.Context, client *Client, agentID, targetID uint64,
	report OpsReport,
) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = client.ReportOps(ctx, agentID, targetID, report); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return err
}

// maxPendingSamples 限制失败重传的样本积压，控制面长时间不可用时丢最旧。
const maxPendingSamples = 10000

func runMetricsLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, log logx.Logger,
) {
	interval := time.Duration(cfg.MetricsIntervalSec) * time.Second
	if interval < 10*time.Second {
		interval = 60 * time.Second
	}
	collector := &metricsCollector{}
	// 上传失败时保留本批次，下个周期与新采样合并重传；此前单次失败整批静默丢失。
	var pending []MetricSample
	upload := func() {
		id := agentID()
		if id == 0 {
			return
		}
		samples := collector.Collect()
		if len(pending) > 0 {
			samples = append(pending, samples...)
			pending = nil
		}
		if len(samples) == 0 {
			return
		}
		if len(samples) > maxPendingSamples {
			samples = samples[len(samples)-maxPendingSamples:]
		}
		if err := client.UploadMetrics(ctx, id, samples); err != nil {
			if ctx.Err() == nil {
				log.Warn("upload metrics failed; will retry next tick", logx.ErrKey, err)
			}
			pending = append([]MetricSample(nil), samples...)
		}
	}
	upload()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			upload()
		}
	}
}

func runInventoryLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, dataDir string, log logx.Logger, plugins PluginController,
) {
	interval := time.Duration(cfg.InventoryIntervalSec) * time.Second
	if interval < 5*time.Minute {
		interval = 6 * time.Hour
	}
	collector := func() {
		id := agentID()
		if id == 0 {
			return
		}
		inventory := CollectInventory(dataDir, plugins)
		// 清单上报此前无任何重试，单次网络抖动就丢掉整轮采集（重跑 rpm -qa 成本高）。
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			if err = client.UploadInventory(ctx, id, inventory); err == nil {
				if ctx.Err() == nil {
					log.Info("inventory uploaded", "packages", len(inventory.Packages))
				}
				return
			}
			if ctx.Err() != nil {
				return
			}
			log.Warn("upload inventory failed",
				"attempt", attempt+1, logx.ErrKey, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt+1) * time.Second):
			}
		}
		if ctx.Err() == nil {
			log.Warn("inventory upload dropped after retries", logx.ErrKey, err)
		}
	}
	go collector()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			collector()
		}
	}
}
