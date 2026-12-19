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

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// telemetrySpool 是事件/制品的磁盘 spool（issue #8）。
//
// 载荷原样落盘（一条一个文件，原子写），文件名携带纳秒时间戳与 taskID：
// 排序即 FIFO 补发顺序，重启后继续补发，原始时间戳随载荷字节保留。
// 容量有上限（跨 events/artifacts 共享配额）：超限先淘汰最旧文件；
// 仍放不下时写入失败，由调用方按「丢弃」计数。
//
// 容量与观测（manage-agent#42）：
//   - 上限：字节（maxBytes，persistence.telemetry_spool.max_mb）+ 可选
//     条数（maxEntries，0=不限条数）；保留期 retainSec>0 时超期文件在
//     下一次 push 前清除（计入 evicted），0 = 不按时间淘汰（缺省）。
//   - 计数：淘汰最旧 → evicted_total（按层级 events/artifacts 细分）；
//     写入失败/仍放不下 → 由调用方 PluginReporter 按层级计入 dropped。
//   - 水位：用量达上限的 watermarkPercent（缺省 80%）时打一次 warn 并在
//     心跳 persistence_stats / manage_agent_persistence_watermark 置位。
//   - 降级：目录不可创建时构造失败，调用方（PluginReporter）显式记录
//     degraded 状态并随心跳/指标上报，绝不静默（#42 验收）。

// spoolFileSuffix 是 spool 文件后缀。
const spoolFileSuffix = ".payload"

// TelemetrySpoolLimits 是 spool 的容量、保留期与水位配置（#42）。
type TelemetrySpoolLimits struct {
	// MaxBytes 字节上限；<=0 取缺省 256MB。
	MaxBytes int64
	// MaxEntries 条数上限；0 = 不限条数（缺省，历史行为）。
	MaxEntries int
	// RetainSec 保留期（秒）；0 = 不按时间淘汰（缺省，历史行为）。
	RetainSec int
	// WatermarkPercent 水位告警阈值（%）；<=0 取 80。
	WatermarkPercent int
}

type telemetrySpool struct {
	dir              string // 根目录；events 与 artifacts 各占一个子目录
	maxBytes         int64
	maxEntries       int
	retain           time.Duration
	watermarkPercent int
	log              logx.Logger

	mu            sync.Mutex
	bytes         int64            // 当前占用（含初始化扫描 + 运行期增减）
	entries       int64            // 当前文件数
	evicted       int64            // 累计淘汰（容量/保留期）
	evictedByTier map[string]int64 // 按层级细分（events/artifacts）
	watermark     bool
	warned        bool
	initOnce      sync.Once
	initErr       error

	// listCache 各层级的排序列表缓存（#119）：积压大时逐条 pop 触发
	// O(N) 目录扫描，排空退化成 O(N²)。缓存 push 时追加（时间戳前缀
	// 单调递增，尾部追加即保序）、remove 时内存摘除，只有未命中才做
	// ReadDir+sort 的 IO。
	listCache map[telemetryTier][]string
}

// newTelemetrySpool 打开（或创建）spool 目录；MaxBytes<=0 取默认 256MB。
// 目录不可创建时返回错误（调用方降级为纯内存队列并显式上报 degraded）。
func newTelemetrySpool(dir string, lim TelemetrySpoolLimits, log logx.Logger) (*telemetrySpool, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("telemetry spool dir is required")
	}
	if lim.MaxBytes <= 0 {
		lim.MaxBytes = defaultSpoolMaxBytes
	}
	if lim.WatermarkPercent <= 0 || lim.WatermarkPercent > 100 {
		lim.WatermarkPercent = heartbeat.DefaultWatermarkPercent
	}
	if log == nil {
		log = logx.Nop()
	}
	for _, sub := range []string{string(tierEvents), string(tierArtifacts)} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create telemetry spool dir: %w", err)
		}
	}
	return &telemetrySpool{
		dir:              dir,
		maxBytes:         lim.MaxBytes,
		maxEntries:       lim.MaxEntries,
		retain:           time.Duration(lim.RetainSec) * time.Second,
		watermarkPercent: lim.WatermarkPercent,
		log:              log,
		evictedByTier:    map[string]int64{},
	}, nil
}

// defaultSpoolMaxBytes 是 spool 容量缺省值（256MB）。
const defaultSpoolMaxBytes = 256 << 20

// tierDir 返回层级的子目录。
func (s *telemetrySpool) tierDir(tier telemetryTier) string {
	return filepath.Join(s.dir, string(tier))
}

// ensureInit 扫描既有文件，恢复占用统计（进程重启后继续配额）。
func (s *telemetrySpool) ensureInit() error {
	s.initOnce.Do(func() {
		var total int64
		var count int64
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
				count++
				if info, err := e.Info(); err == nil {
					total += info.Size()
				}
			}
		}
		s.bytes = total
		s.entries = count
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

	// 保留期清除（retain>0）：两个层级的超期文件都清（跨层级共享配额）。
	if s.retain > 0 {
		s.sweepExpiredLocked(time.Now())
	}
	// 容量回收：先删最旧，直到腾出空间或清空。
	if s.exceedsLocked(int64(len(data)), 1) {
		if err := s.evictLocked(tier, int64(len(data)), 1); err != nil {
			return err
		}
		if s.exceedsLocked(int64(len(data)), 1) {
			return fmt.Errorf("telemetry spool full: %d bytes/%d entries in use, limit %d bytes/%d entries, payload %d bytes",
				s.bytes, s.entries, s.maxBytes, s.maxEntries, len(data))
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
	s.entries++
	s.appendCacheLocked(tier, target)
	s.updateWatermarkLocked()
	return nil
}

// listTierLocked 返回该层级 spool 文件的排序列表（缓存优先，未命中才扫目录）。
func (s *telemetrySpool) listTierLocked(tier telemetryTier) ([]string, error) {
	if s.listCache == nil {
		s.listCache = make(map[telemetryTier][]string, 2)
	}
	if cached, ok := s.listCache[tier]; ok {
		return cached, nil
	}
	files, err := listSpoolFiles(s.tierDir(tier))
	if err != nil {
		return nil, err
	}
	s.listCache[tier] = files
	return files, nil
}

// appendCacheLocked push 成功后把新文件追加进缓存尾部（时间戳前缀单调，
// 追加即保序）；缓存尚未建立时不做事，下次访问整体重建。
func (s *telemetrySpool) appendCacheLocked(tier telemetryTier, path string) {
	if s.listCache == nil {
		return
	}
	if cached, ok := s.listCache[tier]; ok {
		s.listCache[tier] = append(cached, path)
	}
}

// dropFromCacheLocked 把已删除的文件从缓存里摘除（纯内存操作，分配新
// 切片避免与调用方正在遍历的旧列表混叠）；缓存尚未建立时不做事。
func (s *telemetrySpool) dropFromCacheLocked(tier telemetryTier, path string) {
	if s.listCache == nil {
		return
	}
	cached, ok := s.listCache[tier]
	if !ok {
		return
	}
	out := make([]string, 0, len(cached))
	for _, p := range cached {
		if p != path {
			out = append(out, p)
		}
	}
	s.listCache[tier] = out
}

// exceedsLocked 判断加入 need 字节 / needEntries 个文件后是否超过任一上限。
func (s *telemetrySpool) exceedsLocked(need int64, needEntries int64) bool {
	if s.bytes+need > s.maxBytes {
		return true
	}
	if s.maxEntries > 0 && s.entries+needEntries > int64(s.maxEntries) {
		return true
	}
	return false
}

// sweepExpiredLocked 清除两个层级中超过保留期的文件（文件名前缀即
// unix 纳秒时间戳），按层级计入 evicted。
// 保留期是显式开启的低频路径，每次都重新扫目录：文件名里的时间戳前缀
// 决定去留，必须以磁盘实况为准；发现的缓存失配（文件已消失）同步摘除。
func (s *telemetrySpool) sweepExpiredLocked(now time.Time) {
	cutoff := now.Add(-s.retain).UnixNano()
	for _, tier := range []telemetryTier{tierEvents, tierArtifacts} {
		files, err := listSpoolFiles(s.tierDir(tier))
		if err != nil {
			continue
		}
		for _, path := range files {
			ts := spoolFileTimestamp(filepath.Base(path))
			if ts == 0 || ts >= cutoff {
				continue
			}
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				continue
			}
			s.entries--
			s.bytes -= info.Size()
			s.evicted++
			s.evictedByTier[string(tier)]++
			s.dropFromCacheLocked(tier, path)
			if s.entries < 0 {
				s.entries = 0
			}
			if s.bytes < 0 {
				s.bytes = 0
			}
		}
	}
}

// evictLocked 淘汰该层级的最旧文件直到腾出 need 字节（只从当前写入层级
// 回收：事件积压不挤掉制品，反之亦然；配额共享、回收隔离）。
// 条数上限同理按当前层级回收。
func (s *telemetrySpool) evictLocked(tier telemetryTier, need int64, needEntries int64) error {
	entries, err := s.listTierLocked(tier)
	if err != nil {
		return err
	}
	for _, path := range entries {
		if !s.exceedsLocked(need, needEntries) {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			// 缓存里的文件已消失（外部清理/更名）：同步缓存后跳过。
			s.dropFromCacheLocked(tier, path)
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		s.bytes -= info.Size()
		s.entries--
		s.evicted++
		s.evictedByTier[string(tier)]++
		s.dropFromCacheLocked(tier, path)
		if s.bytes < 0 {
			s.bytes = 0
		}
		if s.entries < 0 {
			s.entries = 0
		}
	}
	return nil
}

// spoolFileTimestamp 解析文件名前缀的 unix 纳秒时间戳；失败返回 0。
func spoolFileTimestamp(base string) int64 {
	idx := strings.IndexByte(base, '-')
	if idx <= 0 {
		return 0
	}
	var ts int64
	for _, c := range base[:idx] {
		if c < '0' || c > '9' {
			return 0
		}
		ts = ts*10 + int64(c-'0')
	}
	return ts
}

// updateWatermarkLocked 更新水位态并在跨越阈值时打一次 warn。
func (s *telemetrySpool) updateWatermarkLocked() {
	hit := heartbeat.WatermarkHit(s.bytes, s.maxBytes, s.watermarkPercent) ||
		(s.maxEntries > 0 && heartbeat.WatermarkHit(s.entries, int64(s.maxEntries), s.watermarkPercent))
	s.watermark = hit
	if hit && !s.warned {
		s.warned = true
		s.log.Warn("telemetry spool watermark reached",
			"bytes", s.bytes, "max_bytes", s.maxBytes,
			"entries", s.entries, "max_entries", s.maxEntries,
			"percent", s.watermarkPercent)
	}
	if !hit {
		s.warned = false
	}
}

// snapshot 返回观测计数（心跳 persistence_stats 用）。
func (s *telemetrySpool) snapshot() (usedBytes, usedEntries, evicted int64, evictedByTier map[string]int64, watermark bool) {
	if s == nil {
		return 0, 0, 0, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	hit := heartbeat.WatermarkHit(s.bytes, s.maxBytes, s.watermarkPercent) ||
		(s.maxEntries > 0 && heartbeat.WatermarkHit(s.entries, int64(s.maxEntries), s.watermarkPercent))
	byTier := make(map[string]int64, len(s.evictedByTier))
	for k, v := range s.evictedByTier {
		byTier[k] = v
	}
	return s.bytes, s.entries, s.evicted, byTier, hit
}

// pop 取出该层级最旧的一条载荷（路径 + 字节）；调用方上传成功后必须
// remove。没有可补发的载荷时返回 ("", nil, nil)。
// 列表走缓存（#119）：push 追加 / remove 摘除，未命中才扫目录，
// 排空积压从 O(N²) 回到线性。
func (s *telemetrySpool) pop(tier telemetryTier) (string, []byte, error) {
	if s == nil {
		return "", nil, nil
	}
	if err := s.ensureInit(); err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.listTierLocked(tier)
	if err != nil {
		return "", nil, err
	}
	for _, path := range entries {
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				// 并发清理竞态：同步缓存后跳过该条，继续取下一批。
				s.dropFromCacheLocked(tier, path)
				continue
			}
			return "", nil, err
		}
		return path, data, nil
	}
	return "", nil, nil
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
	s.entries--
	if s.bytes < 0 {
		s.bytes = 0
	}
	if s.entries < 0 {
		s.entries = 0
	}
	s.mu.Unlock()
	return nil
}

// backlog 返回 spool 的积压条数与字节数（自监控指标）。
// 直接返回锁下计数器（#119）：该函数每个 Prometheus 抓取周期被调多次、
// 每次心跳/指标 tick 也各调一次，逐文件 ReadDir+stat 的大积压实现会把
// 心跳一起拖住。首次调用触发一次性的初始化扫描，之后零 IO。
func (s *telemetrySpool) backlog() (items int64, bytes int64) {
	if s == nil {
		return 0, 0
	}
	if err := s.ensureInit(); err != nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.entries, s.bytes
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
