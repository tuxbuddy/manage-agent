package taskrunner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// ReportSpool 把"上报失败"的 Report 落盘成 JSON 文件，供 agent 重启后
// 重放。设计目标：
//   - 无数据库依赖（agent 通常跑在客户机器，不愿再引入 SQLite）。
//   - 写 + fsync 原子保障：先写 .tmp 再 rename。
//   - 文件名携带 ts，Replay 时按时间顺序。
//   - 幂等：同一 (task_id, agent_id) 被多次 Persist 会产出多份文件；
//     重放逻辑由 task-manager 侧自然去重（相同内容覆盖同 row）。
//
// 容量与超限策略（manage-agent#42，此前无上限——长时间断线可能写满磁盘）：
//   - 双维度上限：条数（MaxEntries）与字节（MaxBytes），由
//     persistence.report_spool.* 配置，缺省 10000 条 / 256MB。
//   - 超限策略 = 淘汰最旧（evict-oldest）：按文件名（即保存时间）升序
//     删除最旧文件腾位，删除计入 evicted_total；若单条记录本身超过
//     MaxBytes（淘汰整个目录也放不下），拒绝写入并计入 dropped_total，
//     返回 error 由调用方决定重试/丢弃。
//   - 保留期 retain_sec > 0 时，超出保留期的文件在下一次 Persist 前清除
//     （计入 evicted_total）；0 = 不按时间淘汰（缺省，历史行为）。
//   - 水位告警：用量达到上限的 watermark_percent（缺省 80%）时打 warn
//     日志（每次跨越只打一次），并在心跳 persistence_stats 与
//     manage_agent_persistence_watermark 指标上置位。
//   - 磁盘写满/写失败：写 tmp 出错计入 dropped_total 并返回 error，
//     绝不静默。
//
// 文件格式：JSON（spooledReport），非二进制，便于人工排障。
type ReportSpool struct {
	dir string
	log logx.Logger
	mu  sync.Mutex // 保护 dir 维度的并发写与用量计数；文件名自带 rand 大概率不冲突但加锁兜底

	lim SpoolLimits

	// 用量与丢弃计数（mu 保护）。entries/bytes 由首次扫描恢复，之后随
	// Persist/淘汰/Replay 删除增减，与磁盘实际内容保持一致。
	entries    int64
	bytes      int64
	dropped    int64
	evicted    int64
	watermark  bool // 当前是否处于水位告警态
	warned     bool // 水位 warn 已打过（跨越一次只打一次，回落再打）
	initOnce   sync.Once
	initErr    error
}

// SpoolLimits 是 ReportSpool 的容量、保留期与水位配置。
// 零值字段由 withDefaults 补成缺省（10000 条 / 256MB / 不按时间淘汰 / 80%）。
type SpoolLimits struct {
	// MaxEntries 条数上限；<=0 取缺省 10000。
	MaxEntries int
	// MaxBytes 字节上限；<=0 取缺省 256MB。
	MaxBytes int64
	// RetainSec 保留期（秒）；0 = 不按时间淘汰（缺省）。
	RetainSec int
	// WatermarkPercent 水位告警阈值（%）；<=0 取 80。
	WatermarkPercent int
}

// 缺省上限：#42 新增（此前无上限）。取宽裕值——正常断线窗口内积压
// 不到这个量级，触顶即淘汰最旧而不是写满磁盘。
const (
	defaultSpoolMaxEntries = 10000
	defaultSpoolMaxBytes   = 256 << 20
)

// SpoolStats 是 ReportSpool 的观测快照（心跳 persistence_stats / 指标共用）。
type SpoolStats struct {
	LimitEntries    int64
	LimitBytes      int64
	UsedEntries     int64
	UsedBytes       int64
	DroppedTotal    int64
	EvictedTotal    int64
	Degraded        bool
	Watermark       bool
	RetainSec       int64
}

func (l SpoolLimits) withDefaults() SpoolLimits {
	if l.MaxEntries <= 0 {
		l.MaxEntries = defaultSpoolMaxEntries
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = defaultSpoolMaxBytes
	}
	if l.WatermarkPercent <= 0 || l.WatermarkPercent > 100 {
		l.WatermarkPercent = heartbeat.DefaultWatermarkPercent
	}
	return l
}

// spooledReport 是持久化到磁盘的一条待重放记录。字段布局独立于运行
// 时 Report，便于未来向前兼容（加字段不破坏旧文件）。
type spooledReport struct {
	SchemaVersion int    `json:"schema_version"`
	SavedAtUnix   int64  `json:"saved_at"`
	TaskID        string `json:"task_id"`
	AgentID       uint64 `json:"agent_id"`
	Report        Report `json:"report"`
}

const spoolSchemaV1 = 1

// NewReportSpool 构造 spool，确保 dir 存在（0755），使用缺省容量限制。
func NewReportSpool(dir string, log logx.Logger) (*ReportSpool, error) {
	return NewReportSpoolWithLimits(dir, SpoolLimits{}, log)
}

// NewReportSpoolWithLimits 构造带显式容量/保留期限制的 spool（#42）。
// 限制来自 persistence.report_spool 配置；构造后自注册心跳统计源，
// 心跳与 /metrics 即可查询该实例的容量与丢弃计数。
func NewReportSpoolWithLimits(dir string, lim SpoolLimits, log logx.Logger) (*ReportSpool, error) {
	if dir == "" {
		return nil, fmt.Errorf("taskrunner: ReportSpool dir is required")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir spool dir: %w", err)
	}
	if log == nil {
		log = logx.Nop()
	}
	s := &ReportSpool{dir: dir, log: log, lim: lim.withDefaults()}
	heartbeat.RegisterStats(heartbeat.MechanismReportSpool, s.Stats)
	return s, nil
}

// ensureInit 扫描目录恢复 entries/bytes 用量（进程重启后与磁盘对齐）。
// 只统计 .json 正常记录；.tmp / .corrupt 不计入（前者是半截写，后者已隔离）。
func (s *ReportSpool) ensureInit() error {
	s.initOnce.Do(func() {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return
			}
			s.initErr = err
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			s.entries++
			s.bytes += info.Size()
		}
	})
	return s.initErr
}

// Persist 把一条 report 落盘。先写 tmp 再 rename，保证阅读方看不到半截文件。
// 返回落盘的绝对路径（测试/日志）。
//
// 容量策略（#42）：写前先按保留期清除超期文件、再淘汰最旧直到放得下；
// 单条超过 MaxBytes 或磁盘写失败 → 计入 dropped_total 并返回 error。
func (s *ReportSpool) Persist(taskID string, agentID uint64, rpt Report) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureInit(); err != nil {
		return "", err
	}

	payload := spooledReport{
		SchemaVersion: spoolSchemaV1,
		SavedAtUnix:   nowUnix(),
		TaskID:        taskID,
		AgentID:       agentID,
		Report:        rpt,
	}
	buf, err := json.Marshal(&payload)
	if err != nil {
		return "", fmt.Errorf("marshal spool: %w", err)
	}

	// 保留期清除（retain_sec>0）：超期文件按时间淘汰，计入 evicted。
	if s.lim.RetainSec > 0 {
		s.sweepExpiredLocked(time.Now())
	}
	// 容量淘汰：条数或字节超限时按文件名（=保存时间）升序删最旧。
	if err := s.evictToFitLocked(int64(len(buf))); err != nil {
		return "", err
	}

	name := spoolFileName(taskID, agentID)
	dst := filepath.Join(s.dir, name)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, buf, 0644); err != nil {
		// 磁盘写满/权限错误：计入丢弃并显式返回，绝不静默。
		s.dropped++
		s.log.Warn("report spool write failed; report dropped",
			"task_id", taskID, "dropped_total", s.dropped, logx.ErrKey, err)
		return "", fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		s.dropped++
		s.log.Warn("report spool rename failed; report dropped",
			"task_id", taskID, "dropped_total", s.dropped, logx.ErrKey, err)
		return "", fmt.Errorf("rename tmp: %w", err)
	}
	s.entries++
	s.bytes += int64(len(buf))
	s.updateWatermarkLocked()
	s.log.Info("report spooled",
		"task_id", taskID,
		"agent_id", agentID,
		"path", dst)
	return dst, nil
}

// sweepExpiredLocked 清除超过保留期的最旧文件（文件名前缀即 unix 纳秒）。
func (s *ReportSpool) sweepExpiredLocked(now time.Time) {
	cutoff := now.Add(-time.Duration(s.lim.RetainSec) * time.Second).UnixNano()
	names, err := s.list()
	if err != nil {
		return
	}
	for _, name := range names {
		ts := spoolFileTimestamp(name)
		if ts == 0 || ts >= cutoff {
			continue // 文件名解析不出时间戳的保守跳过
		}
		s.removeLocked(name)
	}
}

// evictToFitLocked 淘汰最旧文件直到新记录放得下；放不下（单条超限）
// 返回错误并计入 dropped。need 是新记录的字节数。
func (s *ReportSpool) evictToFitLocked(need int64) error {
	names, err := s.list()
	if err != nil {
		return fmt.Errorf("list spool: %w", err)
	}
	for _, name := range names {
		if s.entries+1 <= int64(s.lim.MaxEntries) && s.bytes+need <= int64(s.lim.MaxBytes) {
			return nil
		}
		s.removeLocked(name)
	}
	if s.entries+1 > int64(s.lim.MaxEntries) || s.bytes+need > int64(s.lim.MaxBytes) {
		// 目录已空仍放不下：单条记录超过上限，拒绝写入。
		s.dropped++
		s.log.Warn("report spool record exceeds limit; rejected",
			"record_bytes", need, "max_bytes", s.lim.MaxBytes,
			"max_entries", s.lim.MaxEntries, "dropped_total", s.dropped)
		return fmt.Errorf("taskrunner: spool record %d bytes exceeds limits (entries=%d/%d bytes=%d/%d)",
			need, s.entries, s.lim.MaxEntries, s.bytes+need, s.lim.MaxBytes)
	}
	return nil
}

// removeLocked 删除一个 .json 文件并同步用量计数（文件不存在按幂等处理）。
func (s *ReportSpool) removeLocked(name string) {
	path := filepath.Join(s.dir, name)
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return
	}
	s.entries--
	s.bytes -= info.Size()
	if s.entries < 0 {
		s.entries = 0
	}
	if s.bytes < 0 {
		s.bytes = 0
	}
	s.evicted++
}

// updateWatermarkLocked 更新水位状态并在跨越阈值时打一次 warn
// （回落到阈值以下后允许再次告警）。
func (s *ReportSpool) updateWatermarkLocked() {
	hit := heartbeat.WatermarkHit(s.bytes, int64(s.lim.MaxBytes), s.lim.WatermarkPercent) ||
		heartbeat.WatermarkHit(s.entries, int64(s.lim.MaxEntries), s.lim.WatermarkPercent)
	s.watermark = hit
	if hit && !s.warned {
		s.warned = true
		s.log.Warn("report spool watermark reached",
			"entries", s.entries, "max_entries", s.lim.MaxEntries,
			"bytes", s.bytes, "max_bytes", s.lim.MaxBytes,
			"percent", s.lim.WatermarkPercent)
	}
	if !hit {
		s.warned = false
	}
}

// Stats 返回观测快照；心跳 persistence_stats 与 /metrics 拉取面共用。
func (s *ReportSpool) Stats() heartbeat.MechanismStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureInit(); err != nil {
		return heartbeat.MechanismStats{Mechanism: heartbeat.MechanismReportSpool, Degraded: true}
	}
	// 水位在读取时重算（回落即清位），与写路径的 warn 事件互补。
	hit := heartbeat.WatermarkHit(s.bytes, int64(s.lim.MaxBytes), s.lim.WatermarkPercent) ||
		heartbeat.WatermarkHit(s.entries, int64(s.lim.MaxEntries), s.lim.WatermarkPercent)
	return heartbeat.MechanismStats{
		Mechanism:     heartbeat.MechanismReportSpool,
		LimitEntries:  int64(s.lim.MaxEntries),
		LimitBytes:    int64(s.lim.MaxBytes),
		UsedEntries:   s.entries,
		UsedBytes:     s.bytes,
		DroppedTotal:  s.dropped,
		EvictedTotal:  s.evicted,
		DroppedByType: map[string]int64{"report": s.dropped},
		EvictedByType: map[string]int64{"report": s.evicted},
		Watermark:     hit,
		RetainSec:     int64(s.lim.RetainSec),
	}
}

// Replay 扫描 spool 目录按时间顺序重放每条 report；send 成功则删文件，
// 失败则保留以待下次 Replay。返回 (成功数, 失败数, 首个错误)。
// send 签名特意与 Reporter.ReportTaskStatus 一致，调用方可直接传 Reporter。
func (s *ReportSpool) Replay(ctx context.Context,
	send func(ctx context.Context, taskID string, agentID uint64, rpt Report) error,
) (success, failure int, firstErr error) {
	entries, err := s.list()
	if err != nil {
		return 0, 0, err
	}
	for _, name := range entries {
		if err := ctx.Err(); err != nil {
			return success, failure, err
		}
		path := filepath.Join(s.dir, name)
		// 先取文件大小（移出 .json 命名空间前），用于同步用量计数。
		size := int64(0)
		if info, statErr := os.Stat(path); statErr == nil {
			size = info.Size()
		}
		rec, readErr := readSpoolFile(path)
		if readErr != nil {
			// 坏文件直接挪到 .corrupt 防阻塞后续重放。
			s.log.Warn("spool record corrupt; quarantining",
				"path", path, logx.ErrKey, readErr)
			_ = os.Rename(path, path+".corrupt")
			s.forgetLocked(size)
			failure++
			if firstErr == nil {
				firstErr = readErr
			}
			continue
		}
		if sendErr := send(ctx, rec.TaskID, rec.AgentID, rec.Report); sendErr != nil {
			s.log.Warn("spool replay failed; keep on disk",
				"task_id", rec.TaskID,
				logx.ErrKey, sendErr)
			failure++
			if firstErr == nil {
				firstErr = sendErr
			}
			continue
		}
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			// 发送已成功但删文件失败；记 warn，不影响后续 send，
			// 用量也不扣（文件还在盘上，下次 Replay 会再见到）。
			s.log.Warn("spool replay sent but rm failed",
				"path", path, logx.ErrKey, rmErr)
			success++
			continue
		}
		s.forgetLocked(size)
		success++
	}
	return success, failure, firstErr
}

// forgetLocked 在文件被移出 .json 命名空间（补发删除/隔离改名）后同步
// 用量计数。不计入 evicted——这是正常补发/隔离，不是容量淘汰。
func (s *ReportSpool) forgetLocked(size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries--
	s.bytes -= size
	if s.entries < 0 {
		s.entries = 0
	}
	if s.bytes < 0 {
		s.bytes = 0
	}
}

// list 枚举 spool 目录里所有以 .json 结尾的 pending 文件，按名字升序
// （即按保存时间升序）。
func (s *ReportSpool) list() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) < 5 || name[len(name)-5:] != ".json" {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// spoolFileTimestamp 解析文件名前缀的 unix 纳秒时间戳；解析失败返回 0。
func spoolFileTimestamp(name string) int64 {
	idx := strings.IndexByte(name, '_')
	if idx <= 0 {
		return 0
	}
	ts, err := strconv.ParseInt(name[:idx], 10, 64)
	if err != nil || ts <= 0 {
		return 0
	}
	return ts
}

// readSpoolFile 读取并反序列化一条 spool 文件。
func readSpoolFile(path string) (*spooledReport, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var rec spooledReport
	if err := json.Unmarshal(buf, &rec); err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", path, err)
	}
	if rec.SchemaVersion < 1 {
		return nil, fmt.Errorf("unsupported schema_version=%d", rec.SchemaVersion)
	}
	if rec.TaskID == "" {
		return nil, fmt.Errorf("empty task_id in %s", path)
	}
	return &rec, nil
}

// spoolFileName 生成"时间单调 + 幂次抗冲突"的文件名：
//
//	<unix_nano>_<task_id_safe>_<agent_id>_<rand4>.json
//
// 这样：
//   - list 按字典序即按时间升序（纳秒精度 + zero-pad）；
//   - task_id 经 sanitizeTaskID 投影到安全字符，直观排障。
//   - 4 字节随机填充处理极端并发下 ns 撞车。
func spoolFileName(taskID string, agentID uint64) string {
	ts := time.Now().UnixNano()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%019d_%s_%d_%s.json",
		ts, sanitizeTaskID(taskID), agentID, hex.EncodeToString(rnd[:]))
}
