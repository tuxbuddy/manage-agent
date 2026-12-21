package selfupdate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// reportFixture 是补报器测试夹具：捕获上报批次并可控返回状态码。
type reportFixture struct {
	mu       sync.Mutex
	batches  [][]Event
	status   int
	paths    []string
	tokens   []string
	srv      *httptest.Server
	journal  string
	offset   string
	reporter *Reporter
}

func newReportFixture(t *testing.T, batchSize int) *reportFixture {
	t.Helper()
	dir := t.TempDir()
	fx := &reportFixture{
		status:  200,
		journal: filepath.Join(dir, "journal.jsonl"),
		offset:  filepath.Join(dir, "report.offset"),
	}
	fx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		fx.paths = append(fx.paths, r.URL.Path)
		fx.tokens = append(fx.tokens, r.Header.Get("X-Agent-Token"))
		status := fx.status
		fx.mu.Unlock()
		if status >= 400 {
			w.WriteHeader(status)
			return
		}
		var payload struct {
			Events []Event `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fx.mu.Lock()
		fx.batches = append(fx.batches, payload.Events)
		fx.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fx.srv.Close)

	r := NewReporter(fx.srv.URL, 42, "tok-secret", fx.journal, fx.offset, nil)
	r.BatchSize = batchSize
	r.Client = fx.srv.Client()
	fx.reporter = r
	return fx
}

// appendEvent 追加一条完整事件行，返回该行字节数。
func (fx *reportFixture) appendEvent(t *testing.T, id string) int64 {
	t.Helper()
	line, err := json.Marshal(Event{ID: id, Event: "replaced", ToVersion: "0.3.0",
		TS: time.Unix(1700000000, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	line = append(line, '\n')
	jf, err := os.OpenFile(fx.journal, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer jf.Close()
	if _, err := jf.Write(line); err != nil {
		t.Fatal(err)
	}
	return int64(len(line))
}

func (fx *reportFixture) appendRaw(t *testing.T, raw string) {
	t.Helper()
	jf, err := os.OpenFile(fx.journal, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer jf.Close()
	if _, err := jf.WriteString(raw); err != nil {
		t.Fatal(err)
	}
}

func (fx *reportFixture) totalReported() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	n := 0
	for _, b := range fx.batches {
		n += len(b)
	}
	return n
}

func (fx *reportFixture) batchCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return len(fx.batches)
}

func (fx *reportFixture) readOffset(t *testing.T) int64 {
	t.Helper()
	raw, err := os.ReadFile(fx.offset)
	if err != nil {
		t.Fatalf("read offset: %v", err)
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		t.Fatalf("parse offset %q: %v", raw, err)
	}
	return n
}

func TestReporter_BacklogThenIdempotent(t *testing.T) {
	fx := newReportFixture(t, 50)
	var size int64
	for _, id := range []string{"e1", "e2", "e3"} {
		size += fx.appendEvent(t, id)
	}
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if n != 3 || fx.totalReported() != 3 || fx.batchCount() != 1 {
		t.Fatalf("n=%d total=%d batches=%d", n, fx.totalReported(), fx.batchCount())
	}
	if got := fx.readOffset(t); got != size {
		t.Fatalf("offset = %d, want %d", got, size)
	}
	// 再报一次：无新事件，不重复上报。
	n, err = fx.reporter.ReportOnce(context.Background())
	if err != nil || n != 0 || fx.totalReported() != 3 {
		t.Fatalf("second round n=%d err=%v total=%d", n, err, fx.totalReported())
	}
	// 鉴权面：路径与令牌。
	fx.mu.Lock()
	path, token := fx.paths[0], fx.tokens[0]
	fx.mu.Unlock()
	if path != "/api/v1/agents/42/self-update-events" {
		t.Fatalf("path = %s", path)
	}
	if token != "tok-secret" {
		t.Fatalf("token = %q", token)
	}
}

func TestReporter_BatchSplit(t *testing.T) {
	fx := newReportFixture(t, 2)
	for _, id := range []string{"e1", "e2", "e3", "e4"} {
		fx.appendEvent(t, id)
	}
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if n != 4 || fx.batchCount() != 2 {
		t.Fatalf("n=%d batches=%d, want 4/2", n, fx.batchCount())
	}
}

func TestReporter_FailureKeepsOffset(t *testing.T) {
	fx := newReportFixture(t, 50)
	fx.appendEvent(t, "e1")
	fx.appendEvent(t, "e2")

	fx.mu.Lock()
	fx.status = 500
	fx.mu.Unlock()
	if _, err := fx.reporter.ReportOnce(context.Background()); err == nil {
		t.Fatal("expected error on 500")
	}
	if _, err := os.Stat(fx.offset); err == nil {
		t.Fatal("offset must not advance on failure")
	}

	fx.mu.Lock()
	fx.status = 200
	fx.mu.Unlock()
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if n != 2 || fx.totalReported() != 2 {
		t.Fatalf("n=%d total=%d, want 2/2", n, fx.totalReported())
	}
}

func TestReporter_PartialTailLineWaitsForNextRound(t *testing.T) {
	fx := newReportFixture(t, 50)
	first := fx.appendEvent(t, "e1")
	fx.appendRaw(t, `{"id":"e2","event":"noop"`) // 没有换行的半行

	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if n != 1 {
		t.Fatalf("n = %d, want 1 (half line must wait)", n)
	}
	if got := fx.readOffset(t); got != first {
		t.Fatalf("offset = %d, want %d", got, first)
	}

	// 半行补完 → 下一轮上报。
	fx.appendRaw(t, "}\n")
	n, err = fx.reporter.ReportOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("second round n=%d err=%v, want 1", n, err)
	}
}

func TestReporter_SkipsCorruptLine(t *testing.T) {
	fx := newReportFixture(t, 50)
	good, _ := json.Marshal(Event{ID: "e1", Event: "noop"})
	fx.appendRaw(t, string(good)+"\n"+"garbage-not-json\n"+string(good)+"\n")
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if n != 2 || fx.totalReported() != 2 {
		t.Fatalf("n=%d total=%d, want 2 (corrupt line skipped)", n, fx.totalReported())
	}
}

func TestReporter_MissingJournal(t *testing.T) {
	fx := newReportFixture(t, 50)
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestReporter_TruncatedJournalReplays(t *testing.T) {
	fx := newReportFixture(t, 50)
	fx.appendEvent(t, "e1")
	if _, err := fx.reporter.ReportOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// journal 被截断重建（偏移大于文件长度）→ 观测到截断即把偏移重置落盘，
	// 随后的重放由服务端按事件 id 去重。
	if err := os.WriteFile(fx.journal, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := fx.reporter.ReportOnce(context.Background()); err != nil || n != 0 {
		t.Fatalf("post-truncate round n=%d err=%v, want 0", n, err)
	}
	if got := fx.readOffset(t); got != 0 {
		t.Fatalf("offset after truncate = %d, want 0", got)
	}
	fx.appendEvent(t, "e1")
	fx.appendEvent(t, "e2")
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if n != 2 {
		t.Fatalf("n = %d, want 2", n)
	}
}

func TestReporter_OversizedLineSkippedAndOffsetAdvances(t *testing.T) {
	fx := newReportFixture(t, 50)
	fx.appendEvent(t, "e1")
	fx.appendRaw(t, strings.Repeat("x", maxJournalLineBytes+1024)+"\n")
	fx.appendEvent(t, "e2")

	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if n != 2 || fx.totalReported() != 2 {
		t.Fatalf("n=%d total=%d, want 2/2", n, fx.totalReported())
	}
	st, err := os.Stat(fx.journal)
	if err != nil {
		t.Fatal(err)
	}
	if got := fx.readOffset(t); got != st.Size() {
		t.Fatalf("offset = %d, want %d (oversized line must be skipped)", got, st.Size())
	}
}

func TestReporter_CorruptOnlyLinesAdvanceOffset(t *testing.T) {
	fx := newReportFixture(t, 50)
	fx.appendRaw(t, "garbage-not-json\n{\"bad\":true}\n")
	st, err := os.Stat(fx.journal)
	if err != nil {
		t.Fatal(err)
	}

	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v, want 0/nil", n, err)
	}
	if got := fx.readOffset(t); got != st.Size() {
		t.Fatalf("offset = %d, want %d (corrupt lines must not be re-read forever)", got, st.Size())
	}
	if n, err := fx.reporter.ReportOnce(context.Background()); err != nil || n != 0 {
		t.Fatalf("second round n=%d err=%v", n, err)
	}
}

func TestReporter_CorruptOffsetResets(t *testing.T) {
	fx := newReportFixture(t, 50)
	if err := os.WriteFile(fx.offset, []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	fx.appendEvent(t, "e1")
	n, err := fx.reporter.ReportOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v, want 1", n, err)
	}
}
