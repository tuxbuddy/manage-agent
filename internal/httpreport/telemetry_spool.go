package httpreport

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// telemetrySpool 是事件/制品的磁盘 spool（issue #8）。
//
// 载荷原样落盘（一条一个文件，原子写），文件名携带纳秒时间戳与 taskID：
// 排序即 FIFO 补发顺序，重启后继续补发，原始时间戳随载荷字节保留。
// 容量有上限（跨 events/artifacts 共享配额）：超限先淘汰最旧文件；
// 仍放不下时写入失败，由调用方按「丢弃」计数。

// spoolFileSuffix 是 spool 文件后缀。
const spoolFileSuffix = ".payload"

type telemetrySpool struct {
	dir      string // 根目录；events 与 artifacts 各占一个子目录
	maxBytes int64

	mu       sync.Mutex
	bytes    int64 // 当前占用（含初始化扫描 + 运行期增减）
	initOnce sync.Once
	initErr  error
}

// newTelemetrySpool 打开（或创建）spool 目录；maxBytes<=0 取默认 256MB。
// 目录不可创建时返回错误（调用方降级为纯内存队列）。
func newTelemetrySpool(dir string, maxBytes int64) (*telemetrySpool, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("telemetry spool dir is required")
	}
	if maxBytes <= 0 {
		maxBytes = defaultSpoolMaxBytes
	}
	for _, sub := range []string{string(tierEvents), string(tierArtifacts)} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create telemetry spool dir: %w", err)
		}
	}
	return &telemetrySpool{dir: dir, maxBytes: maxBytes}, nil
}

// defaultSpoolMaxBytes 是 spool 容量缺省值（256MB）。
const defaultSpoolMaxBytes = 256 << 20

// tierDir 返回层级的子目录。
func (s *telemetrySpool) tierDir(tier telemetryTier) string {
	return filepath.Join(s.dir, string(tier))
}

// initOnce 扫描既有文件，恢复占用统计（进程重启后继续配额）。
func (s *telemetrySpool) ensureInit() error {
	s.initOnce.Do(func() {
		var total int64
		for _, tier := range []telemetryTier{tierEvents, tierArtifacts} {
			entries, err := os.ReadDir(s.tierDir(tier))
			if err != nil {
				s.initErr = err
				return
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				if info, err := e.Info(); err == nil {
					total += info.Size()
				}
			}
		}
		s.bytes = total
	})
	return s.initErr
}

// push 把一条载荷写入 spool；容量超限时先淘汰最旧文件，仍放不下则报错。
func (s *telemetrySpool) push(tier telemetryTier, data []byte, taskID uint64) error {
	if s == nil {
		return errors.New("telemetry spool is disabled")
	}
	if err := s.ensureInit(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// 容量回收：先删最旧，直到腾出空间或清空。
	if s.bytes+int64(len(data)) > s.maxBytes {
		if err := s.evictLocked(tier, int64(len(data))); err != nil {
			return err
		}
		if s.bytes+int64(len(data)) > s.maxBytes {
			return fmt.Errorf("telemetry spool full: %d bytes in use, limit %d, payload %d bytes",
				s.bytes, s.maxBytes, len(data))
		}
	}

	name := fmt.Sprintf("%020d-%020d%s", time.Now().UnixNano(), taskID, spoolFileSuffix)
	target := filepath.Join(s.tierDir(tier), name)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		os.Remove(tmp)
		return err
	}
	s.bytes += int64(len(data))
	return nil
}

// evictLocked 淘汰该层级的最旧文件直到腾出 need 字节（只从当前写入层级
// 回收：事件积压不挤掉制品，反之亦然；配额共享、回收隔离）。
func (s *telemetrySpool) evictLocked(tier telemetryTier, need int64) error {
	entries, err := listSpoolFiles(s.tierDir(tier))
	if err != nil {
		return err
	}
	for _, path := range entries {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		s.bytes -= info.Size()
		if s.bytes < 0 {
			s.bytes = 0
		}
		if s.bytes+need <= s.maxBytes {
			return nil
		}
	}
	return nil
}

// pop 取出该层级最旧的一条载荷（路径 + 字节）；调用方上传成功后必须
// remove。没有可补发的载荷时返回 ("", nil, nil)。
func (s *telemetrySpool) pop(tier telemetryTier) (string, []byte, error) {
	if s == nil {
		return "", nil, nil
	}
	if err := s.ensureInit(); err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := listSpoolFiles(s.tierDir(tier))
	if err != nil {
		return "", nil, err
	}
	if len(entries) == 0 {
		return "", nil, nil
	}
	data, err := os.ReadFile(entries[0])
	if err != nil {
		if os.IsNotExist(err) {
			// 并发清理竞态：视为空，下一轮再取。
			return "", nil, nil
		}
		return "", nil, err
	}
	return entries[0], data, nil
}

// remove 删除已成功补发的 spool 文件并回收配额。
func (s *telemetrySpool) remove(path string) error {
	if s == nil || path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	s.mu.Lock()
	s.bytes -= info.Size()
	if s.bytes < 0 {
		s.bytes = 0
	}
	s.mu.Unlock()
	return nil
}

// backlog 返回 spool 的积压条数与字节数（自监控指标）。
func (s *telemetrySpool) backlog() (items int64, bytes int64) {
	if s == nil {
		return 0, 0
	}
	var count int64
	var total int64
	for _, tier := range []telemetryTier{tierEvents, tierArtifacts} {
		entries, err := listSpoolFiles(s.tierDir(tier))
		if err != nil {
			continue
		}
		count += int64(len(entries))
		for _, p := range entries {
			if info, err := os.Stat(p); err == nil {
				total += info.Size()
			}
		}
	}
	return count, total
}

// listSpoolFiles 按文件名升序（即 FIFO）列出该层级目录下的 spool 文件。
func listSpoolFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), spoolFileSuffix) {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}
