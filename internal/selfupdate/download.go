package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"github.com/oekit/pkg/encoding"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Downloader 下载升级制品。
//
// 下载过程具备三个性质：断点续传（.part 文件 + Range 请求）、
// 落盘即算 sha256（避免二次读盘）、下载前做磁盘空间预检。
type Downloader struct {
	// Client 为 HTTP 客户端；为 nil 时使用带超时的默认客户端。
	Client *http.Client
	// Timeout 单次下载超时；<=0 时不额外限制（受 ctx 约束）。
	Timeout time.Duration
	// MinFreeMB 下载前要求的最小可用空间（MiB）。
	MinFreeMB int64
	// StatFS 返回给定路径所在文件系统的可用字节数；为 nil 时跳过空间预检。
	StatFS func(path string) (uint64, error)
}

// Download 把 url 指向的制品下载到 dest，返回落盘文件的 sha256 十六进制。
//
// expectSize > 0 时要求字节数完全一致；下载先写 dest+".part"，完成后改名，
// 因此中途失败不会留下"看起来完整"的 dest。
func (d *Downloader) Download(ctx context.Context, rawURL, dest string, expectSize int64) (string, error) {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", fmt.Errorf("create staging dir: %w", err)
	}
	if err := d.checkFreeSpace(dest, expectSize); err != nil {
		return "", err
	}
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}

	part := dest + ".part"
	var offset int64
	if st, err := os.Stat(part); err == nil {
		offset = st.Size()
	}
	// 残留 .part 比目标还大（此前失败/被篡改）：丢弃从头下载，避免
	// Range 起始越界或期望字节数计算成负数。
	if expectSize > 0 && offset > expectSize {
		_ = os.Remove(part)
		offset = 0
	}

	client := d.Client
	if client == nil {
		client = &http.Client{}
	}

	var resp *http.Response
	flags := os.O_CREATE | os.O_WRONLY
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return "", fmt.Errorf("build request: %w", err)
		}
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		}
		resp, err = client.Do(req)
		if err != nil {
			return "", fmt.Errorf("download %s: %w", rawURL, err)
		}
		switch resp.StatusCode {
		case http.StatusOK:
			// 服务端不支持续传：从头重下。
			flags |= os.O_TRUNC
			offset = 0
		case http.StatusPartialContent:
			// 206 必须从请求的 offset 开始：服务端忽略 Range 却返回 206
			// 或缓存错位时，追加会把旧偏移的数据拼进来造成静默损坏。
			if cr := strings.TrimSpace(resp.Header.Get("Content-Range")); cr != "" {
				start, ok := contentRangeStart(cr)
				if !ok || start != offset {
					resp.Body.Close()
					return "", fmt.Errorf("download %s: content-range mismatch: got %q, want start %d", rawURL, cr, offset)
				}
			}
			flags |= os.O_APPEND
		case http.StatusRequestedRangeNotSatisfiable:
			// 断点已失效：丢弃残留并从头重下（重试一次）。
			resp.Body.Close()
			_ = os.Remove(part)
			if attempt == 1 {
				// 重试后仍 416：必须报错退出；此前 continue 落到循环外，
				// 会拿已关闭的响应体继续 io.Copy 并返回误导性的读错误。
				return "", fmt.Errorf("download %s: unexpected status %d", rawURL, http.StatusRequestedRangeNotSatisfiable)
			}
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
			offset = 0
			continue
		default:
			resp.Body.Close()
			return "", fmt.Errorf("download %s: unexpected status %d", rawURL, resp.StatusCode)
		}
		break
	}
	defer resp.Body.Close()

	f, err := os.OpenFile(part, flags, 0o755)
	if err != nil {
		return "", fmt.Errorf("open staging file: %w", err)
	}
	reader := io.Reader(resp.Body)
	if expectSize > 0 {
		// 多读 1 字节即可判定超长，避免被恶意/错配服务端写到磁盘满。
		remaining := expectSize - offset + 1
		if remaining < 1 {
			remaining = 1
		}
		reader = io.LimitReader(resp.Body, remaining)
	}
	written, err := io.Copy(f, reader)
	closeErr := f.Close()
	if err != nil {
		return "", fmt.Errorf("write staging file: %w", err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close staging file: %w", closeErr)
	}
	if expectSize > 0 && offset+written != expectSize {
		return "", fmt.Errorf("downloaded size mismatch: got %d want %d", offset+written, expectSize)
	}

	sum, err := fileSHA256(part)
	if err != nil {
		return "", err
	}
	if err := os.Rename(part, dest); err != nil {
		return "", fmt.Errorf("finalize staging file: %w", err)
	}
	return sum, nil
}

// contentRangeStart 解析 Content-Range 头（"bytes <start>-<end>/<total>"）
// 的起始偏移；格式不合法返回 false。
func contentRangeStart(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "bytes ") {
		return 0, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(value, "bytes "))
	dash := strings.IndexByte(spec, '-')
	if dash <= 0 {
		return 0, false
	}
	start, err := strconv.ParseInt(spec[:dash], 10, 64)
	if err != nil || start < 0 {
		return 0, false
	}
	return start, true
}

// checkFreeSpace 在下载前确认磁盘留有足够空间。
func (d *Downloader) checkFreeSpace(dest string, expectSize int64) error {
	if d.StatFS == nil {
		return nil
	}
	free, err := d.StatFS(filepath.Dir(dest))
	if err != nil {
		return fmt.Errorf("stat free space: %w", err)
	}
	need := uint64(d.MinFreeMB) * 1024 * 1024
	if expectSize > 0 && uint64(expectSize)*2 > need {
		need = uint64(expectSize) * 2
	}
	if free < need {
		return fmt.Errorf("insufficient free space: have %d bytes, need %d bytes", free, need)
	}
	return nil
}

// fileSHA256 计算文件摘要。
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, digest, err := encoding.Sha256Tee(f, io.Discard)
	if err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return digest, nil
}

// ErrNoSpaceLeft 是磁盘空间不足的哨兵错误（便于上层分类）。
var ErrNoSpaceLeft = errors.New("insufficient free space")
