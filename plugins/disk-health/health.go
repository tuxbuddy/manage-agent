package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// 风险分级（issue #44 第 4 条：趋势上升即预警；阈值取业界保守值）。
const (
	LevelOK          = "ok"
	LevelWarn        = "warn"
	LevelCritical    = "critical"
	LevelUnknown     = "unknown"     // 覆盖不完整：无法确认健康（kmsg-only 且无错误）
	LevelUnsupported = "unsupported" // SMART 与 kmsg 双不可用
)

const (
	// 离线不可修复扇区 / NVMe 介质错误 ≥1 即坏盘实锤。
	riskCriticalUncorrectable = 1
	riskCriticalMediaErrors   = 1
	// SSD 寿命消耗阈值。
	riskWarnPercentUsed     = 80
	riskCriticalPercentUsed = 95
	// kmsg 兜底窗口内 I/O 错误行数阈值（issue 案例是聚集性坏区）。
	riskKmsgCritical = 50
	// 单设备上限（防标签膨胀；/sys/block 现实中远少于此）。
	maxDevices = 32
)

// candidateDiskPrefixes 是候选整盘前缀（/sys/block 只列整盘，不含分区）。
// loop/ram/zram/sr/dm-/md 不是目标；USB 移动盘（issue 案例）必须保留。
var candidateDiskPrefixes = []string{"sd", "hd", "vd", "xvd", "nvme", "mmcblk"}

// skipDiskPrefixes 明确排除的伪设备。
var skipDiskPrefixes = []string{"loop", "ram", "zram", "sr", "dm-", "md", "fd"}

// filterCandidateDisks 从 /sys/block 名列表筛出候选整盘（纯函数，供单测）。
func filterCandidateDisks(names []string) []string {
	var out []string
	for _, n := range names {
		skip := false
		for _, p := range skipDiskPrefixes {
			if strings.HasPrefix(n, p) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		for _, p := range candidateDiskPrefixes {
			if strings.HasPrefix(n, p) {
				out = append(out, n)
				break
			}
		}
	}
	sort.Strings(out)
	if len(out) > maxDevices {
		out = out[:maxDevices]
	}
	return out
}

// listCandidateDisks 枚举 root（生产为 /sys/block）中的候选整盘；枚举
// 失败返回错误（调用方据此走 unsupported 路径，不猜设备列表）。
func listCandidateDisks(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return filterCandidateDisks(names), nil
}

// parentDisk 把 kmsg 里的设备名（可能是分区，如 sda1 / nvme0n1p2）归到
// 已知整盘；不匹配任何已知整盘时返回空串（调用方保留原始名）。
func parentDisk(name string, disks []string) string {
	for _, d := range disks {
		if name == d {
			return d
		}
		if strings.HasPrefix(name, d) && len(name) > len(d) && isDigit(name[len(d)]) {
			return d
		}
	}
	return ""
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// ---- 趋势状态（上次采集的关键计数，用于「上升即预警」） ----

// devState 是单设备上次采集快照。
type devState struct {
	Reallocated    uint64 `json:"reallocated,omitempty"`
	Pending        uint64 `json:"pending,omitempty"`
	Uncorrectable  uint64 `json:"uncorrectable,omitempty"`
	MediaErrors    uint64 `json:"media_errors,omitempty"`
	PercentageUsed int64  `json:"percentage_used,omitempty"`
	At             string `json:"at,omitempty"`
}

// stateFile 是趋势状态整体（落盘在插件工作目录，读写均 best-effort）。
type stateFile struct {
	Devices map[string]devState `json:"devices"`
}

func loadState(path string) (stateFile, error) {
	var st stateFile
	raw, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return stateFile{}, err
	}
	if st.Devices == nil {
		st.Devices = map[string]devState{}
	}
	return st, nil
}

func saveState(path string, st stateFile) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// 原子写：先临时文件再改名，避免半截状态文件。
	tmp := path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- 风险评估（纯逻辑，供单测） ----

// assessInput 是单设备风险评估输入。
type assessInput struct {
	Dev           string
	SMART         *SMARTData // nil = SMART 不可达
	SMARTErr      string
	KmsgErrors    int64
	KmsgAvailable bool
	Prev          *devState // nil = 无趋势基线
	StateOK       bool      // 状态文件可读写（趋势可用）
}

// assessVerdict 是评估结论。
type assessVerdict struct {
	Level  string
	Reason string
}

// raiseLevel 按严重度抬升等级（ok < warn < critical）。
func raiseLevel(cur, want string) string {
	rank := func(l string) int {
		switch l {
		case LevelCritical:
			return 2
		case LevelWarn:
			return 1
		default:
			return 0
		}
	}
	if rank(want) > rank(cur) {
		return want
	}
	return cur
}

// assessDevice 判定单设备风险等级（阈值 + 趋势 + kmsg 兜底语义）。
// 语义边界：
//   - 有 SMART：按坏盘三要素/NVMe 指标阈值 + 与上次快照的上升量判定；
//     kmsg 窗口内有 I/O 错误时至少抬到 warn（SMART 干净但内核在报错
//     → 盘/线缆已在坏，不能报 ok）；
//   - 无 SMART、kmsg 有错误 → warn/critical（兜底证据）；
//   - 无 SMART、kmsg 无错误 → unknown（覆盖不完整，绝不冒充 ok）；
//   - 双不可用 → unsupported + 结构化原因。
func assessDevice(in assessInput) assessVerdict {
	var reasons []string

	if in.SMART != nil {
		level := LevelOK
		s := in.SMART
		if s.Uncorrectable >= riskCriticalUncorrectable {
			level = LevelCritical
			reasons = append(reasons, "离线不可修复扇区 "+itoa64(s.Uncorrectable))
		}
		if s.MediaErrors >= riskCriticalMediaErrors {
			level = LevelCritical
			reasons = append(reasons, "NVMe 介质错误 "+itoa64(s.MediaErrors))
		}
		if s.PercentageUsed >= riskCriticalPercentUsed {
			level = LevelCritical
			reasons = append(reasons, "寿命消耗 "+itoa(s.PercentageUsed)+"%")
		}
		if s.Reallocated > 0 {
			level = raiseLevel(level, LevelWarn)
			reasons = append(reasons, "重分配扇区 "+itoa64(s.Reallocated))
		}
		if s.Pending > 0 {
			level = raiseLevel(level, LevelWarn)
			reasons = append(reasons, "待处理扇区 "+itoa64(s.Pending))
		}
		if s.PercentageUsed >= riskWarnPercentUsed && s.PercentageUsed < riskCriticalPercentUsed {
			level = raiseLevel(level, LevelWarn)
			reasons = append(reasons, "寿命消耗 "+itoa(s.PercentageUsed)+"%")
		}
		// 趋势：任一计数较上次上升即预警（issue 第 4 条）。
		if in.Prev != nil {
			for _, d := range trendDeltas(s, in.Prev) {
				level = raiseLevel(level, LevelWarn)
				reasons = append(reasons, d)
			}
		}
		// kmsg 兜底证据抬级（SMART 干净 ≠ 内核没在报错）。
		if in.KmsgErrors > 0 {
			level = raiseLevel(level, LevelWarn)
			reasons = append(reasons, "kmsg 窗口内 I/O 错误 "+itoa(in.KmsgErrors))
		}
		return assessVerdict{Level: level, Reason: strings.Join(reasons, "; ")}
	}

	// SMART 不可达：kmsg 兜底。
	smartErr := in.SMARTErr
	if smartErr == "" {
		smartErr = "SMART 不可达"
	}
	if in.KmsgErrors >= riskKmsgCritical {
		return assessVerdict{
			Level:  LevelCritical,
			Reason: "SMART 不可达（" + smartErr + "）；kmsg 兜底：窗口内 I/O 错误 " + itoa(in.KmsgErrors),
		}
	}
	if in.KmsgErrors > 0 {
		return assessVerdict{
			Level:  LevelWarn,
			Reason: "SMART 不可达（" + smartErr + "）；kmsg 兜底：窗口内 I/O 错误 " + itoa(in.KmsgErrors),
		}
	}
	if in.KmsgAvailable {
		return assessVerdict{
			Level:  LevelUnknown,
			Reason: "SMART 不可达（" + smartErr + "）；kmsg 窗口内无 I/O 错误（覆盖不完整，非完整健康检查）",
		}
	}
	return assessVerdict{
		Level:  LevelUnsupported,
		Reason: "SMART 不可达（" + smartErr + "）且 /dev/kmsg 不可读",
	}
}

// trendDeltas 对比上次快照，返回「上升」描述列表（无基线/状态不可用时为空）。
func trendDeltas(cur *SMARTData, prev *devState) []string {
	var out []string
	if cur.Reallocated > prev.Reallocated {
		out = append(out, "重分配扇区较上次上升 "+itoa64(cur.Reallocated-prev.Reallocated)+"（→"+itoa64(cur.Reallocated)+"）")
	}
	if cur.Pending > prev.Pending {
		out = append(out, "待处理扇区较上次上升 "+itoa64(cur.Pending-prev.Pending)+"（→"+itoa64(cur.Pending)+"）")
	}
	if cur.Uncorrectable > prev.Uncorrectable {
		out = append(out, "不可修复扇区较上次上升 "+itoa64(cur.Uncorrectable-prev.Uncorrectable))
	}
	if cur.MediaErrors > prev.MediaErrors {
		out = append(out, "NVMe 介质错误较上次上升 "+itoa64(cur.MediaErrors-prev.MediaErrors))
	}
	if cur.PercentageUsed > prev.PercentageUsed {
		out = append(out, "寿命消耗较上次上升 "+itoa(cur.PercentageUsed-prev.PercentageUsed)+"%")
	}
	return out
}

// nextState 由本次 SMART 结果生成下轮基线。
func nextState(s *SMARTData, at string) devState {
	return devState{
		Reallocated:    s.Reallocated,
		Pending:        s.Pending,
		Uncorrectable:  s.Uncorrectable,
		MediaErrors:    s.MediaErrors,
		PercentageUsed: s.PercentageUsed,
		At:             at,
	}
}

func itoa(v int64) string    { return strconv.FormatInt(v, 10) }
func itoa64(v uint64) string { return strconv.FormatUint(v, 10) }
