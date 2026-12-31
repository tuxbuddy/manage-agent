package httpreport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oekit/logx"
)

func newTestFileWorker(t *testing.T, root string) *fileWorker {
	t.Helper()
	w := newFileWorker(nil, func() uint64 { return 1 }, root, nil, fileDownloadDefaultMax, logx.Nop())
	w.reportFn = func(context.Context, uint64, FileResultReport) error { return nil }
	return w
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFileRejectsTraversalAndBadPaths(t *testing.T) {
	root := t.TempDir()
	w := newTestFileWorker(t, root)
	for _, p := range []string{"", "etc/passwd", "/etc/../etc/passwd", "/a/../../b", "/a" + string(rune(0)) + "b"} {
		if _, err := w.list(p, nil); err == nil {
			t.Fatalf("list(%q) should be rejected", p)
		} else {
			var fe *fileErr
			if !errors.As(err, &fe) || fe.code != "invalid_path" {
				t.Fatalf("list(%q) error = %v, want invalid_path", p, err)
			}
		}
	}
}

func TestFileListSortsAndMarksSymlinks(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "etc/os-release"), []byte("ID=test\n"))
	writeTestFile(t, filepath.Join(root, "var/log/app.log"), []byte("line1\n"))
	writeTestFile(t, filepath.Join(root, "zfile.txt"), []byte("z"))
	if err := os.Symlink("/etc/os-release", filepath.Join(root, "var/log/latest")); err != nil {
		t.Fatal(err)
	}
	w := newTestFileWorker(t, root)

	res, err := w.list("/", nil)
	if err != nil {
		t.Fatalf("list /: %v", err)
	}
	if res.Path != "/" || res.Truncated {
		t.Fatalf("unexpected list result: %+v", res)
	}
	if len(res.Entries) < 3 {
		t.Fatalf("expected entries, got %+v", res.Entries)
	}
	// 目录在前、名称升序。
	seenFile := false
	for _, e := range res.Entries {
		if e.Type == "dir" && seenFile {
			t.Fatalf("dir %q after file entry", e.Name)
		}
		if e.Type != "dir" {
			seenFile = true
		}
	}

	logRes, err := w.list("/var/log", nil)
	if err != nil {
		t.Fatalf("list /var/log: %v", err)
	}
	var link *fileEntry
	for i := range logRes.Entries {
		if logRes.Entries[i].Name == "latest" {
			link = &logRes.Entries[i]
		}
	}
	if link == nil || link.Type != "symlink" || link.SymlinkTarget != "/etc/os-release" {
		t.Fatalf("symlink entry = %+v", link)
	}
	if link.Mode == "" {
		t.Fatalf("entry metadata missing: %+v", link)
	}

	// 按名称过滤。
	filtered, err := w.list("/var/log", json.RawMessage("{\"q\":\"APP\"}"))
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Entries) != 1 || filtered.Entries[0].Name != "app.log" {
		t.Fatalf("filter result = %+v", filtered.Entries)
	}

	// 截断标记。
	trunc, err := w.list("/var/log", json.RawMessage("{\"limit\":1}"))
	if err != nil {
		t.Fatal(err)
	}
	if !trunc.Truncated || len(trunc.Entries) != 1 {
		t.Fatalf("limit result = %+v truncated=%v", trunc.Entries, trunc.Truncated)
	}
}

func TestFileResolvesHostAbsoluteSymlinksInsideRoot(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "usr/share/zoneinfo/UTC"), []byte("TZif-fake"))
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/UTC", filepath.Join(root, "etc/localtime")); err != nil {
		t.Fatal(err)
	}
	w := newTestFileWorker(t, root)

	// 绝对软链必须按 file_root 重新落地，而不是打开容器自己的 /usr/share/zoneinfo/UTC。
	res, err := w.read("/etc/localtime", nil)
	if err != nil {
		t.Fatalf("read /etc/localtime: %v", err)
	}
	if res.Content != "TZif-fake" || res.Path != "/usr/share/zoneinfo/UTC" {
		t.Fatalf("unexpected read result: %+v", res)
	}

	// 相对软链（含 ..）在根内解析。
	if err := os.Symlink("../usr/share/zoneinfo/UTC", filepath.Join(root, "etc/utc-rel")); err != nil {
		t.Fatal(err)
	}
	stat, err := w.stat("/etc/utc-rel")
	if err != nil {
		t.Fatalf("stat relative symlink: %v", err)
	}
	if stat.Type != "file" || stat.Size != int64(len("TZif-fake")) {
		t.Fatalf("stat = %+v", stat)
	}
}

func TestFileRejectsSymlinkEscapeAndDenyPaths(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "host")
	writeTestFile(t, filepath.Join(root, "etc/os-release"), []byte("ID=test\n"))
	writeTestFile(t, filepath.Join(parent, "outside.txt"), []byte("secret"))
	// 指向根外（相对路径上跳）。
	if err := os.Symlink("../outside.txt", filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	// 根外相对路径经 etc/ 再上跳出去。
	if err := os.Symlink("../../outside.txt", filepath.Join(root, "etc/deep-escape")); err != nil {
		t.Fatal(err)
	}
	// 内建拒绝目录 /proc。
	writeTestFile(t, filepath.Join(root, "proc/version"), []byte("Linux"))
	w := newTestFileWorker(t, root)

	for _, p := range []string{"/escape", "/etc/deep-escape"} {
		if _, err := w.read(p, nil); err == nil {
			t.Fatalf("read(%q) should be denied", p)
		} else {
			var fe *fileErr
			if !errors.As(err, &fe) || fe.code != "denied_by_policy" {
				t.Fatalf("read(%q) error = %v, want denied_by_policy", p, err)
			}
		}
	}
	for _, p := range []string{"/proc", "/proc/version"} {
		if _, err := w.list(p, nil); err == nil {
			t.Fatalf("list(%q) should be denied", p)
		} else {
			var fe *fileErr
			if !errors.As(err, &fe) || fe.code != "denied_by_policy" {
				t.Fatalf("list(%q) error = %v, want denied_by_policy", p, err)
			}
		}
	}
	// 追加拒绝路径。
	w2 := newFileWorker(nil, func() uint64 { return 1 }, root, []string{"/etc"}, fileDownloadDefaultMax, logx.Nop())
	if _, err := w2.list("/etc", nil); err == nil {
		t.Fatal("extra deny path /etc should be denied")
	}
}

func TestFileReadTruncatesAndDetectsBinary(t *testing.T) {
	root := t.TempDir()
	// 多字节字符恰好跨过 limit 边界：200 个「中」= 600 字节，limit=301 时截断到 100 个字符。
	content := strings.Repeat("中", 200)
	writeTestFile(t, filepath.Join(root, "text.txt"), []byte(content))
	writeTestFile(t, filepath.Join(root, "bin.dat"), []byte{'a', 0, 'b'})
	w := newTestFileWorker(t, root)

	res, err := w.read("/text.txt", json.RawMessage("{\"offset\":0,\"limit\":301}"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Encoding != "utf-8" {
		t.Fatalf("expected truncated utf-8: %+v", res)
	}
	if len([]rune(res.Content)) != 100 {
		t.Fatalf("expected 100 runes after cut, got %d", len([]rune(res.Content)))
	}
	if !json.Valid([]byte("\"" + res.Content + "\"")) {
		t.Fatalf("content is not valid utf-8: %q", res.Content)
	}

	// 默认上限读取（文件小于上限 → 不截断）。
	all, err := w.read("/text.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if all.Truncated || all.Content != content {
		t.Fatalf("default read: truncated=%v len=%d", all.Truncated, len(all.Content))
	}

	// 偏移越界 → 空内容且不截断。
	end, err := w.read("/text.txt", json.RawMessage("{\"offset\":9999}"))
	if err != nil {
		t.Fatal(err)
	}
	if end.Content != "" || end.Truncated {
		t.Fatalf("offset past EOF: %+v", end)
	}

	// 二进制拒绝预览。
	binRes, err := w.read("/bin.dat", nil)
	if err != nil {
		t.Fatal(err)
	}
	if binRes.Encoding != "binary" || binRes.Content != "" {
		t.Fatalf("binary read = %+v", binRes)
	}

	// 目录不可 read，缺失路径在分类层映射为 not_found。
	var fe *fileErr
	if _, err := w.read("/", nil); !errors.As(err, &fe) || fe.code != "not_regular" {
		t.Fatalf("read dir error = %v", err)
	}
	_, missingErr := w.list("/missing", nil)
	status, code, _ := classifyFileError(missingErr)
	if status != "failed" || code != "not_found" {
		t.Fatalf("list missing classify = %s/%s (%v)", status, code, missingErr)
	}
}

func TestFileDownloadChunksAndDigest(t *testing.T) {
	root := t.TempDir()
	// 3 个完整块 + 100 字节尾块。
	size := 3*fileChunkSize + 100
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 31)
	}
	writeTestFile(t, filepath.Join(root, "big.bin"), data)
	w := newTestFileWorker(t, root)

	var reports []FileResultReport
	w.reportFn = func(_ context.Context, _ uint64, rep FileResultReport) error {
		reports = append(reports, rep)
		return nil
	}
	if err := w.download(context.Background(), 7, FileWorkRequest{ID: 42, Op: "download", Path: "/big.bin"}); err != nil {
		t.Fatalf("download: %v", err)
	}
	if len(reports) != 4 {
		t.Fatalf("chunk count = %d, want 4", len(reports))
	}
	var got bytes.Buffer
	for i, rep := range reports {
		if rep.RequestID != 42 || rep.Status != "done" || rep.Chunk == nil {
			t.Fatalf("report %d = %+v", i, rep)
		}
		if rep.Chunk.Seq != i {
			t.Fatalf("seq = %d, want %d", rep.Chunk.Seq, i)
		}
		got.Write(rep.Chunk.Data)
		last := i == len(reports)-1
		if rep.Chunk.Last != last {
			t.Fatalf("chunk %d last=%v want %v", i, rep.Chunk.Last, last)
		}
		if last {
			if rep.TotalSize != int64(size) {
				t.Fatalf("total_size = %d, want %d", rep.TotalSize, size)
			}
			sum := sha256.Sum256(data)
			if rep.SHA256 != hex.EncodeToString(sum[:]) {
				t.Fatalf("sha256 = %s, want %s", rep.SHA256, hex.EncodeToString(sum[:]))
			}
		}
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("downloaded bytes differ (got %d, want %d)", got.Len(), len(data))
	}

	// 空文件 → 单个空末块。
	writeTestFile(t, filepath.Join(root, "empty"), nil)
	reports = nil
	if err := w.download(context.Background(), 7, FileWorkRequest{ID: 43, Op: "download", Path: "/empty"}); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].Chunk == nil || !reports[0].Chunk.Last || len(reports[0].Chunk.Data) != 0 {
		t.Fatalf("empty download reports = %+v", reports)
	}
	sum := sha256.Sum256(nil)
	if reports[0].SHA256 != hex.EncodeToString(sum[:]) || reports[0].TotalSize != 0 {
		t.Fatalf("empty digest = %+v", reports[0])
	}

	// 超过下载上限 → too_large。
	w.maxDownload = 1024
	err := w.download(context.Background(), 7, FileWorkRequest{ID: 44, Op: "download", Path: "/big.bin"})
	var fe *fileErr
	if !errors.As(err, &fe) || fe.code != "too_large" {
		t.Fatalf("download limit error = %v", err)
	}
}

func TestClassifyFileError(t *testing.T) {
	root := t.TempDir()
	w := newTestFileWorker(t, root)

	status, code, _ := classifyFileError(&fileErr{code: "denied_by_policy", msg: "x"})
	if status != "denied" || code != "denied_by_policy" {
		t.Fatalf("denied classify = %s/%s", status, code)
	}
	_, err := w.list("/does-not-exist", nil)
	status, code, _ = classifyFileError(err)
	if status != "failed" || code != "not_found" {
		t.Fatalf("missing classify = %s/%s (%v)", status, code, err)
	}
}
