package httpreport

// diagnosis_loop_test.go 诊断拉取循环与回传可靠性测试（manage-agent#66）：
// 卸载指令先于新任务处理、任务执行 → 回传、Outbox 幂等（同一任务已有
// 未投递结果时不重复执行/不双发）。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
)

// TestLoopUnloadDirectiveBeforeNewTask 拉取循环：unload_directives 必须先于
// 新任务处理（不在途的指令回传 probe_unload），随后新任务执行并回传。
func TestLoopUnloadDirectiveBeforeNewTask(t *testing.T) {
	var mu sync.Mutex
	var sequence []string
	var unloadReport, taskReport DiagnosisReport
	pullCount := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/artifacts", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"artifact":{"id":3,"sha256":"cafe","size":12,"md5":""}}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pullCount++
		first := pullCount == 1
		mu.Unlock()
		if !first {
			_, _ = w.Write([]byte(`{"code":0,"data":{"list":[],"unload_directives":[]}}`))
			return
		}
		// 第一次拉取同时下发卸载指令与新任务。
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{
			"list":[{"task_id":12,"attempt_id":1,"template":"cpu_profile",
				"params":{},"duration_sec":2,"risk_level":"medium",
				"required_capability":"ebpf.oncpu"}],
			"unload_directives":[{"task_id":9,"template":"sched_offcpu","reason":"canceled"}]}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/9/result", func(w http.ResponseWriter, r *http.Request) {
		var report DiagnosisReport
		_ = json.NewDecoder(r.Body).Decode(&report)
		mu.Lock()
		unloadReport = report
		sequence = append(sequence, "unload")
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/12/result", func(w http.ResponseWriter, r *http.Request) {
		var report DiagnosisReport
		_ = json.NewDecoder(r.Body).Decode(&report)
		mu.Lock()
		taskReport = report
		sequence = append(sequence, "task")
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"profile","phase":"started"}'
sleep 0.2 & wait $!
printf '%s\n' '{"record":"profile.artifact","probe":"profile","artifact_ref":"r1","actual_duration_s":0.2,"samples":10,"bytes":8,"folded":"main;run 10\n"}'
printf '%s\n' '{"record":"profile.pprof","probe":"profile","artifact_ref":"r2","bytes":4,"pprof":"AAAA"}'
while :; do sleep 0.2 & wait $!; done
`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	executor := testExecutor(client, sensor.bin, t.TempDir(), nil, nil)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		runDiagnosisLoopWith(ctx, executor, client, func() uint64 { return 7 },
			config.ControlPlaneConfig{OpsPollIntervalSec: 3},
			t.TempDir(), logx.Nop(), nil)
	}()

	waitForDiagnosis(t, 20*time.Second, "两条回传都到达", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sequence) == 2
	})
	cancel()
	select {
	case <-loopDone:
	case <-time.After(45 * time.Second):
		t.Fatal("诊断循环未在 ctx 取消后退出")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sequence) != 2 || sequence[0] != "unload" || sequence[1] != "task" {
		t.Fatalf("处理顺序 = %v，卸载指令必须先于新任务", sequence)
	}
	if unloadReport.Status != "probe_unload" || !unloadReport.UnloadConfirmed {
		t.Fatalf("unload report = %+v", unloadReport)
	}
	if taskReport.Status != "succeeded" {
		t.Fatalf("task report = %+v", taskReport)
	}
	if taskReport.Artifact == nil || taskReport.Artifact.ArtifactID == 0 {
		t.Fatalf("cpu_profile 回传应带制品: %+v", taskReport.Artifact)
	}
}

// TestLoopSkipsReexecutionWhenResultPending 任务在途/结果未投递时重复下发
// 不会二次挂载探针（sensor 只被拉起一次）：在途按 task_id 跳过，收敛后按
// Outbox pending 跳过。
func TestLoopSkipsReexecutionWhenResultPending(t *testing.T) {
	var mu sync.Mutex
	pullCount := 0
	failPosts := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		pullCount++
		mu.Unlock()
		// 每次都下发同一任务（模拟控制面因未收到回传而重复下发）。
		_, _ = w.Write([]byte(`{"code":0,"data":{
			"list":[{"task_id":55,"attempt_id":1,"template":"cpu_profile",
				"params":{},"duration_sec":1,"risk_level":"medium",
				"required_capability":"ebpf.oncpu"}],"unload_directives":[]}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/55/result", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		failPosts++
		failing := failPosts <= 3 // reportDiagnosisWithRetry 的 3 次直传全失败
		mu.Unlock()
		if failing {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"profile","phase":"started"}'
printf '%s\n' '{"record":"profile.artifact","probe":"profile","artifact_ref":"r1","actual_duration_s":0.1,"samples":1,"bytes":4,"folded":"a 1\n"}'
printf '%s\n' '{"record":"profile.pprof","probe":"profile","artifact_ref":"r2","bytes":4,"pprof":"AAAA"}'
while :; do sleep 0.2 & wait $!; done
`)
	ob, err := outbox.Open(filepath.Join(t.TempDir(), "ob.db"), outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}
	defer ob.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	executor := testExecutor(client, sensor.bin, t.TempDir(), nil, nil)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		runDiagnosisLoopWith(ctx, executor, client, func() uint64 { return 7 },
			config.ControlPlaneConfig{OpsPollIntervalSec: 3},
			t.TempDir(), logx.Nop(), ob)
	}()

	// 等到至少三次拉取（首轮执行 + 回传失败 + 后续轮次命中去重跳过）。
	waitForDiagnosis(t, 30*time.Second, "至少三轮拉取", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return pullCount >= 3
	})
	cancel()
	select {
	case <-loopDone:
	case <-time.After(45 * time.Second):
		t.Fatal("诊断循环未退出")
	}

	// 结果仍在 Outbox（回传失败没丢），且 sensor 只被拉起过一次。
	if entry, found, ferr := ob.FindPending(kindDiagnosis, "55"); ferr != nil || !found {
		t.Fatalf("结果应留在 outbox pending: found=%v err=%v", found, ferr)
	} else if entry.ID == 0 {
		t.Fatal("pending 条目异常")
	}
	data, err := os.ReadFile(sensor.argsLog)
	if err != nil {
		t.Fatalf("read args log: %v", err)
	}
	launches := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			launches++
		}
	}
	if launches != 1 {
		t.Fatalf("sensor 被拉起 %d 次，重复下发不应重复执行", launches)
	}
}

// TestDeliverDiagnosisReportIdempotent 同一任务的结果重复投递在 pending 期间
// 被 Outbox 去重（ErrDuplicate），不会产生第二次发送。
func TestDeliverDiagnosisReportIdempotent(t *testing.T) {
	var mu sync.Mutex
	posts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/77/result", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		posts++
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway) // 直传失败
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	ob, err := outbox.Open(filepath.Join(t.TempDir(), "ob.db"), outbox.DefaultLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}
	defer ob.Close()

	report := DiagnosisReport{Status: "succeeded", Message: "采样完成",
		ActualRuntimeMs: 1000, UnloadConfirmed: true}
	// 第一次投递：入队成功但直传失败（ctx 截断重试），结果留 pending。
	ctx1, cancel1 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	_ = deliverDiagnosisReport(ctx1, ob, client, 7, 77, report, logx.Nop())
	cancel1()
	if _, found, ferr := ob.FindPending(kindDiagnosis, "77"); ferr != nil || !found {
		t.Fatalf("首次投递后应留 pending: found=%v err=%v", found, ferr)
	}

	mu.Lock()
	afterFirst := posts
	mu.Unlock()
	if afterFirst == 0 {
		t.Fatal("第一轮至少尝试过一次直传")
	}

	// 第二次投递：pending 期间被去重，不产生新的 POST。
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	err = deliverDiagnosisReport(ctx2, ob, client, 7, 77, report, logx.Nop())
	if err != outbox.ErrDuplicate {
		t.Fatalf("重复投递 err = %v, want ErrDuplicate", err)
	}
	mu.Lock()
	afterSecond := posts
	mu.Unlock()
	if afterSecond != afterFirst {
		t.Fatalf("去重失效: posts %d -> %d", afterFirst, afterSecond)
	}
}
