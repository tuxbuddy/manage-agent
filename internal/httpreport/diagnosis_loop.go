package httpreport

// diagnosis_loop.go 诊断任务拉取循环（manage-agent#66）：
//
//   - 与 ops 同构的 pull → 执行 → report 协议（GET .../diagnosis-tasks、
//     POST .../diagnosis-tasks/:id/result），但执行是长任务（duration 秒级），
//     因此每个任务在独立 goroutine 里跑，轮询环只做领取与调度；
//   - unload_directives 必须先于新任务处理（契约要求）：在途任务优雅停
//     探针（SIGTERM → 进程退出确认）后由执行 goroutine 回传 probe_unload，
//     不在途的任务（agent 重启 / 已结束）直接确认无残留回传；
//   - 幂等：Outbox 里已有该任务未投递结果时不重复执行（防重复挂载探针），
//     只把存量结果提前补发；在途重复下发的任务按 task_id 跳过；
//   - 启动时清理上一代 agent 遗留的孤儿 sensor（进程级残留防线之一，
//     另有 sensor -ttl 看门狗兜底）。
//
// 门控：跟随 control_plane.enable_ops（同属高危远程执行面；节点侧不新增
// 配置项，配置面跟进见 issue 报告的 follow-up）。

import (
	"context"
	"strconv"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// runDiagnosisLoop 构造执行器并进入拉取循环（生产入口）。
func runDiagnosisLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, appCfg *config.Config, dataDir string,
	log logx.Logger, pol *policy.Engine, ob *outbox.Store,
) {
	executor := newDiagnosisExecutor(client, agentID, cfg, appCfg, dataDir, pol, log)
	runDiagnosisLoopWith(ctx, executor, client, agentID, cfg, dataDir, log, ob)
}

// runDiagnosisLoopWith 用注入的执行器进入拉取循环（测试入口）。
//
// ctx 取消时退出：在途任务走优雅停 → probe_unload 回传，回传失败落 Outbox
// 由下次启动补发。
func runDiagnosisLoopWith(ctx context.Context, executor *diagnosisExecutor,
	client *Client, agentID func() uint64, cfg config.ControlPlaneConfig,
	dataDir string, log logx.Logger, ob *outbox.Store,
) {
	// 上一代 agent 的孤儿探针先清掉，再开始领任务（避免租约冲突让新任务
	// 全部 probe skipped）。
	executor.reapOrphanSensors()

	// 轮询节拍沿用 ops 口径：取消/租约超时的卸载指令要及时处理。
	interval := time.Duration(cfg.OpsPollIntervalSec) * time.Second
	if interval < 3*time.Second {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()

	// running 只被轮询 goroutine 访问（执行 goroutine 只读自己的 run 句柄），
	// 无需加锁。
	running := make(map[uint64]*diagnosisRun)

	poll := func() {
		id := agentID()
		if id == 0 {
			return
		}
		pull, err := client.DiagnosisTasks(ctx, id, 5)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("pull diagnosis tasks failed", logx.ErrKey, err)
			}
			return
		}
		// 收尾：已回传完毕的在途执行从注册表摘除。
		for taskID, run := range running {
			if run.finished() {
				delete(running, taskID)
			}
		}
		// 1) 卸载指令优先（契约：必须先于新任务执行的清理动作）。
		for _, directive := range pull.Unloads {
			if run, ok := running[directive.TaskID]; ok {
				log.Info("diagnosis unload directive: stopping in-flight probe",
					"task_id", directive.TaskID,
					"template", directive.Template,
					"reason", directive.Reason)
				run.requestStop()
				select {
				case <-run.done:
				case <-time.After(diagnosisStopWait):
					log.Warn("diagnosis unload directive: stop did not converge in time",
						"task_id", directive.TaskID)
				}
				continue
			}
			// 不在本节点在途：本进程从未挂载（或已随上一代进程消亡 + 启动
			// 清理），确认无残留后回传 probe_unload（控制面按幂等吸收）。
			log.Info("diagnosis unload directive: no in-flight probe on node",
				"task_id", directive.TaskID,
				"template", directive.Template,
				"reason", directive.Reason)
			_ = deliverDiagnosisReport(ctx, ob, client, id, directive.TaskID, DiagnosisReport{
				Status:          "probe_unload",
				Message:         "节点无在途探针（已结束或 agent 重启），确认无残留",
				UnloadConfirmed: true,
			}, log)
		}
		// 2) 领取新任务。
		for _, task := range pull.List {
			if _, ok := running[task.TaskID]; ok {
				continue // 幂等：同一任务在途重复下发
			}
			taskKey := strconv.FormatUint(task.TaskID, 10)
			// Outbox 去重（issue #3 同款）：已有未投递结果时不重复执行，
			// 防重复挂载探针，只把存量结果提前补发。
			if ob != nil {
				if existing, found, findErr := ob.FindPending(kindDiagnosis, taskKey); findErr == nil && found {
					log.Warn("diagnosis task already has unreported result; skipping re-execution",
						"task_id", task.TaskID, "outbox_id", existing.ID)
					_ = ob.RequeueNow(existing.ID)
					continue
				}
			}
			run := newDiagnosisRun(ctx, task)
			running[task.TaskID] = run
			go func(r *diagnosisRun) {
				report := executor.execute(r)
				_ = deliverDiagnosisReport(ctx, ob, client, agentID(), r.task.TaskID, report, log)
				r.finish()
			}(run)
		}
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			// 关停时给在途执行一个有界窗口：优雅停探针（SIGTERM → 卸载）+
			// 结果落 Outbox。超时则放弃等待——sensor 残留由 -ttl 看门狗与
			// 下次启动的孤儿清理兜底。
			deadline := time.After(diagnosisStopWait)
			for _, run := range running {
				if run.finished() {
					continue
				}
				select {
				case <-run.done:
				case <-deadline:
					log.Warn("diagnosis in-flight task did not finish before shutdown",
						"task_id", run.task.TaskID)
					return
				}
			}
			return
		case <-ticker.C:
			poll()
		}
	}
}
