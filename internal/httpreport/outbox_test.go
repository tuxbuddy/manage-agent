package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
)

// newFailingResultServer 起一个结果回执端点，failing 次数内返回 500，
// 之后正常接收并把收到的 report 交给 capture。
func newFailingResultServer(t *testing.T, failFirst int, capture func(CommandReport)) (*Client, error) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/command-tasks/99/result", func(w http.ResponseWriter, r *http.Request) {
		var report CommandReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if failFirst > 0 {
			failFirst--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		capture(report)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
}

// TestCommandWorkerOutboxSurvivesReportFailure 覆盖 issue #3 的核心故障链：
// 执行成功但回传全失败 → 结果持久化 → 「重启」（新 Outbox 实例）→ 补发成功。
func TestCommandWorkerOutboxSurvivesReportFailure(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "report_outbox.db")
	ob, err := outbox.Open(dbPath, outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}

	var delivered CommandReport
	// 前 3 次直传全部失败（模拟网络中断），之后恢复接收。
	client, err := newFailingResultServer(t, 3, func(r CommandReport) { delivered = r })
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "",
		nil, nil, nil, ob, logx.Nop())
	worker.process(context.Background(), CommandTask{
		ActionID: 99, CommandLine: "echo outbox-survivor", TimeoutSec: 5,
	})

	// 结果已在 Outbox 等待补发。
	e, found, err := ob.FindPending(outbox.KindCommand, "99")
	if err != nil || !found {
		t.Fatalf("result not persisted: found=%v err=%v", found, err)
	}
	if e.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1", e.Attempts)
	}
	var stored CommandReport
	if err := json.Unmarshal(e.Payload, &stored); err != nil {
		t.Fatalf("stored payload: %v", err)
	}
	if stored.Status != "success" || stored.ExitCode != 0 {
		t.Fatalf("stored = %+v", stored)
	}
	_ = ob.Close() // 模拟节点重启

	// 重启后：新实例 + 已恢复的控制面 → 补发成功并 acked。
	ob2, err := outbox.Open(dbPath, outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer ob2.Close()
	stats, err := ob2.Stats()
	if err != nil || stats.Pending != 1 {
		t.Fatalf("stats after reboot = %+v err=%v", stats, err)
	}
	entries, _ := ob2.DuePending(timeNowUnix()+3600, 10)
	for _, en := range entries {
		_ = ob2.RequeueNow(en.ID)
	}
	disp := outbox.NewDispatcher(ob2, map[string]outbox.SenderFunc{
		outbox.KindCommand: func(ctx context.Context, en outbox.Entry) error {
			var rpt CommandReport
			if err := json.Unmarshal(en.Payload, &rpt); err != nil {
				return err
			}
			rpt.Attempt = en.Attempt
			rpt.FencingToken = en.FencingToken
			sendCtx, cancel := context.WithTimeout(ctx, reportTimeout)
			defer cancel()
			return client.ReportCommandTask(sendCtx, 7, en.RefID, rpt)
		},
	}, logx.Nop())
	if sent, failed := disp.ReplayOnce(context.Background()); sent != 1 || failed != 0 {
		t.Fatalf("replay sent=%d failed=%d", sent, failed)
	}
	if delivered.Status != "success" || delivered.Attempt != 1 {
		t.Fatalf("delivered = %+v (want attempt=1)", delivered)
	}
	stats, _ = ob2.Stats()
	if stats.Pending != 0 || stats.Acked != 1 {
		t.Fatalf("stats after replay = %+v", stats)
	}
}

// TestCommandWorkerOutboxSkipsReExecution 验证控制面重派同一命令且存量结果
// 未投递时，节点不重复执行（防重复变更），只把存量结果提前补发。
func TestCommandWorkerOutboxSkipsReExecution(t *testing.T) {
	ob, err := outbox.Open(filepath.Join(t.TempDir(), "report_outbox.db"),
		outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}
	defer ob.Close()
	// 存量结果：下次重试时间推到很远（模拟已在退避等待）。
	seeded, _, err := ob.Enqueue(outbox.KindCommand, "99", 99, 7, 0, "",
		[]byte(`{"status":"success","output":"old-result"}`))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := ob.MarkFailed(seeded.ID, timeNowUnixLater(time.Hour)); err != nil {
		t.Fatalf("schedule: %v", err)
	}

	client, err := newFailingResultServer(t, 0, func(CommandReport) {
		t.Error("re-executed task must not report a second result")
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	marker := filepath.Join(t.TempDir(), "ran")
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "",
		nil, nil, nil, ob, logx.Nop())
	worker.process(context.Background(), CommandTask{
		ActionID: 99, CommandLine: "touch " + marker, TimeoutSec: 5,
	})

	if _, err := os.Stat(marker); err == nil {
		t.Fatal("command must not be re-executed when an unreported result exists")
	}
	e, found, err := ob.FindPending(outbox.KindCommand, "99")
	if err != nil || !found || e.ID != seeded.ID {
		t.Fatalf("pending entry = %+v found=%v err=%v", e, found, err)
	}
	if e.NextRetryAt > timeNowUnix() {
		t.Fatalf("existing result should be requeued to now, next_retry=%d", e.NextRetryAt)
	}
}

// TestDeliverOpsReportOutbox 验证 ops 结果经 Outbox：失败留存、成功 acked。
func TestDeliverOpsReportOutbox(t *testing.T) {
	ob, err := outbox.Open(filepath.Join(t.TempDir(), "report_outbox.db"),
		outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}
	defer ob.Close()

	var opsDelivered OpsReport
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/ops-tasks/55/result", func(w http.ResponseWriter, r *http.Request) {
		var report OpsReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode: %v", err)
		}
		opsDelivered = report
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	// Outbox 路径：成功投递 → acked。
	deliverOpsReport(context.Background(), ob, client, 7, 55,
		OpsReport{Status: "success", Message: "ok"}, logx.Nop())
	stats, _ := ob.Stats()
	if stats.Acked != 1 || stats.Pending != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if opsDelivered.Status != "success" || opsDelivered.Attempt != 1 {
		t.Fatalf("delivered = %+v", opsDelivered)
	}

	// 无 Outbox 路径（旧行为）：直接重试直传。
	deliverOpsReport(context.Background(), nil, client, 7, 56,
		OpsReport{Status: "failed", Message: "boom"}, logx.Nop())
	stats, _ = ob.Stats()
	if stats.Acked != 1 {
		t.Fatalf("nil-outbox path must not touch the outbox: %+v", stats)
	}
}

// timeNowUnix / timeNowUnixLater 是测试用的时间辅助。
func timeNowUnix() int64 { return time.Now().Unix() }

func timeNowUnixLater(d time.Duration) time.Time { return time.Now().Add(d) }
