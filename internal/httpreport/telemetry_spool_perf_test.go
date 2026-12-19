// telemetry_spool_perf_test.go spool 积压/出队性能回归（#119）：backlog()
// 走锁下计数器零 IO；列表缓存 push 追加 / remove 摘除保持 FIFO 一致；
// max_entries 显式 0 = 不限。含基准，防 O(N²) 回归。
package httpreport

import (
	"os"
	"path/filepath"
	"testing"
)

// TestTelemetrySpool_BacklogCounters backlog 直接返回计数器：push/pop/remove
// 全程与磁盘实况一致；外部删除的文件在 pop 时被跳过并同步缓存。
func TestTelemetrySpool_BacklogCounters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1 << 20}, nil)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	const n = 5
	var wantBytes int64
	for i := 0; i < n; i++ {
		payload := []byte("0123456789") // 10 字节
		if err := spool.push(tierEvents, payload, uint64(i)); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
		wantBytes += int64(len(payload))
	}
	items, bytesUsed := spool.backlog()
	if items != n || bytesUsed != wantBytes {
		t.Fatalf("backlog = %d items %d bytes, want %d items %d bytes", items, bytesUsed, n, wantBytes)
	}

	// FIFO 排空：pop→remove 一致收敛，backlog 同步下降。
	for i := 0; i < n; i++ {
		path, data, err := spool.pop(tierEvents)
		if err != nil || path == "" {
			t.Fatalf("pop %d: path=%q err=%v", i, path, err)
		}
		if string(data) != "0123456789" {
			t.Fatalf("pop %d payload = %q", i, data)
		}
		if err := spool.remove(path); err != nil {
			t.Fatalf("remove %d: %v", i, err)
		}
	}
	items, bytesUsed = spool.backlog()
	if items != 0 || bytesUsed != 0 {
		t.Fatalf("backlog after drain = %d items %d bytes, want 0", items, bytesUsed)
	}

	// 外部删除：pop 跳过缓存中已消失的文件，返回下一条而不是空。
	if err := spool.push(tierEvents, []byte("aaa"), 1); err != nil {
		t.Fatalf("push: %v", err)
	}
	if err := spool.push(tierEvents, []byte("bbb"), 2); err != nil {
		t.Fatalf("push: %v", err)
	}
	files, _ := listSpoolFiles(spool.tierDir(tierEvents))
	if err := os.Remove(files[0]); err != nil {
		t.Fatalf("external remove: %v", err)
	}
	path, data, err := spool.pop(tierEvents)
	if err != nil || path == "" || string(data) != "bbb" {
		t.Fatalf("pop after external delete = path %q data %q err %v, want bbb", path, data, err)
	}
}

// TestTelemetrySpool_UnlimitedWhenZero max_entries 显式 0 = 不限条数
// （#119：缺省 50000，写 0 保持历史行为）。
func TestTelemetrySpool_UnlimitedWhenZero(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1 << 20, MaxEntries: 0}, nil)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	for i := 0; i < 200; i++ {
		if err := spool.push(tierEvents, []byte("x"), uint64(i)); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	if _, _, evicted, _, _ := spool.snapshot(); evicted != 0 {
		t.Fatalf("unlimited spool evicted = %d, want 0", evicted)
	}
	items, _ := spool.backlog()
	if items != 200 {
		t.Fatalf("items = %d, want 200 (no entry cap)", items)
	}
}

// BenchmarkTelemetrySpoolBacklog 大积压下 backlog 的开销（#119 验收：
// 1 万积压文件 < 10µs，此前 ~27ms）。
func BenchmarkTelemetrySpoolBacklog(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 512 << 20}, nil)
	if err != nil {
		b.Fatalf("new spool: %v", err)
	}
	payload := make([]byte, 256)
	for i := 0; i < 10000; i++ {
		if err := spool.push(tierEvents, payload, uint64(i)); err != nil {
			b.Fatalf("push: %v", err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		spool.backlog()
	}
}

// BenchmarkTelemetrySpoolDrain 排空 1 万积压（#119 验收：总耗时随 N 线性，
// 此前逐条列目录是 O(N²)）。
func BenchmarkTelemetrySpoolDrain(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 512 << 20}, nil)
	if err != nil {
		b.Fatalf("new spool: %v", err)
	}
	payload := make([]byte, 256)
	for i := 0; i < 10000; i++ {
		if err := spool.push(tierEvents, payload, uint64(i)); err != nil {
			b.Fatalf("push: %v", err)
		}
	}
	b.ResetTimer()
	for {
		path, _, err := spool.pop(tierEvents)
		if err != nil {
			b.Fatalf("pop: %v", err)
		}
		if path == "" {
			break
		}
		if err := spool.remove(path); err != nil {
			b.Fatalf("remove: %v", err)
		}
	}
}
