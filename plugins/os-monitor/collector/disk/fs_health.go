package disk

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"golang.org/x/sys/unix"
)

// fs_health 文件系统 inode / 只读挂载采集（manage-agent#88）：
//
//   - 数据源：statfs(2)（golang.org/x/sys/unix.Statfs，取 f_files/f_ffree，
//     与 df -i 的 IUsed/IFree 同源）+ /proc/self/mountinfo（ro 标志、
//     挂载点、fstype）——一次 syscall + 一个 procfs 读，去掉 exec df 依赖；
//   - 伪文件系统过滤沿用 df.go 现有口径（/dev/loop、tmpfs、udev、devtmpfs
//     前缀），序列标签 mountpoint/fstype 有界（单轮上限 max_mounts）；
//   - f_files=0（漏过滤的伪 fs）不除零、不伪造：该挂载点只缺席 inode 两
//     指标，只读状态照常输出（ro 标志来自 mountinfo，不依赖 statfs 成功）。
//
// 开关 disk.fs_health.enabled 默认 false（issue #88）：Manager 未开启不注册
// 本任务——零 statfs、零读 mountinfo、零新序列，disk_df 等既有输出与现状
// 逐字节一致。

// fs_health 采集指标名（集中定义：字典对账 dictionary_test.go 与单测引用
// 同一来源，避免名字漂移）。
const (
	// MetricDiskInodeUsage inode 使用率（(files-ffree)/files %），tags: mountpoint/fstype。
	MetricDiskInodeUsage = "disk_inode_usage"
	// MetricDiskInodeFree 空闲 inode 数（f_ffree），tags: mountpoint/fstype。
	MetricDiskInodeFree = "disk_inode_free"
	// MetricFsReadonly 只读挂载状态（1 只读 / 0 可写），tags: mountpoint/fstype。
	MetricFsReadonly = "fs_readonly"
	// MetricFsMountsTruncated 本轮被 max_mounts 截断的候选挂载点数
	//（仅 >0 时出现，截断如实计数），无标签。
	MetricFsMountsTruncated = "fs_mounts_truncated"
)

// 包内缺省值（cfg.Disk.FsHealth 未配置项的兜底）。
const (
	// DefaultFsHealthInterval 是 fs_health 开启且未配置 interval 时的采集
	// 间隔（秒）：inode 使用率变化慢，60s 与序列放大（挂载点 × 3）折中。
	DefaultFsHealthInterval = 60
	// DefaultFsHealthMaxMounts 是单轮发射挂载点上限：标签基数硬上限
	//（真实主机过滤后远低于此；超限截断并如实计数）。
	DefaultFsHealthMaxMounts = 64
)

// metricTagTrunc 是单标签值长度上限（防单条消息膨胀；SDK 单帧 200KB，
// 与 disk-health/others 同纪律）。
const metricTagTrunc = 300

// FsStat 是 statfs(2) 采到的 inode 面字段（平台 Statfs_t 的最小投影，
// 测试可注入）。
type FsStat struct {
	Files uint64 // f_files：inode 总数
	Ffree uint64 // f_ffree：空闲 inode 数
}

// MountEntry 是 /proc/self/mountinfo 单条挂载记录的采集投影。
type MountEntry struct {
	MountPoint string // 挂载点（\040 等八进制转义已还原）
	Fstype     string // 文件系统类型（"-" 分隔后第 1 字段）
	Source     string // 挂载源（"-" 分隔后第 2 字段，对应 df 首列）
	ReadOnly   bool   // 挂载选项含 ro（内核 remount ro 后为真）
}

// FsHealthTask 文件系统 inode / 只读挂载采集任务。
type FsHealthTask struct {
	task.BaseTask
	cfg *config.AppConfig

	// MountinfoPath 测试可覆写为夹具文件（默认 /proc/self/mountinfo）。
	MountinfoPath string
	// statfsFn 是挂载点 statfs 注入点（默认 unixStatfs；单测用夹具覆盖，
	// 非 Linux 平台跑测试不碰真实 syscall）。
	statfsFn func(path string) (FsStat, error)
}

// NewFsHealthTask 创建 fs_health 采集任务（调用方保证 enabled+interval：
// Manager 侧 enabled && interval>0 才注册）。
func NewFsHealthTask(cfg *config.AppConfig) *FsHealthTask {
	return &FsHealthTask{
		BaseTask: task.BaseTask{
			Name:        "disk_fs_health",
			Interval:    cfg.Disk.FsHealth.Interval,
			LastRunTime: time.Time{},
		},
		cfg:           cfg,
		MountinfoPath: "/proc/self/mountinfo",
		statfsFn:      unixStatfs,
	}
}

// unixStatfs 生产环境的 statfs(2) 实现（x/sys/unix.Statfs，一次 syscall）。
func unixStatfs(path string) (FsStat, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return FsStat{}, err
	}
	// 显式投影最小字段（Statfs_t 在 linux/darwin 的字段位宽不同，统一转
	// uint64；运行目标为 Linux，非 Linux 由 mountinfo 缺席走 unsupported）。
	return FsStat{Files: uint64(st.Files), Ffree: uint64(st.Ffree)}, nil
}

func (t *FsHealthTask) maxMounts() int {
	if t.cfg != nil && t.cfg.Disk.FsHealth.MaxMounts > 0 {
		return t.cfg.Disk.FsHealth.MaxMounts
	}
	return DefaultFsHealthMaxMounts
}

// DoCollect 读取 /proc/self/mountinfo 并产出 inode/只读挂载指标。
// mountinfo 不可读（非 Linux / 权限）→ 结构化 unsupported 错误进采集器
// 自观测（os_monitor.collector.error），不伪造读数。
func (t *FsHealthTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	raw, err := os.ReadFile(t.MountinfoPath)
	if err != nil {
		return nil, fmt.Errorf("fs_health unsupported: read %s: %v", t.MountinfoPath, err)
	}
	return t.buildMetrics(ParseMountinfo(string(raw)), ts.UnixNano()), nil
}

// buildMetrics 组装一轮指标（BuildFsHealthMetrics 的任务侧绑定：上限与
// statfs 注入点来自任务配置）。
func (t *FsHealthTask) buildMetrics(entries []MountEntry, tsNs int64) []*agent.Metric {
	return BuildFsHealthMetrics(entries, t.statfsFn, t.maxMounts(), tsNs)
}

// BuildFsHealthMetrics 是 fs_health 指标组装的纯函数核（单测/字典对账
// 注入夹具挂载点与夹具 statfs）：
//   - 伪文件系统过滤沿用 df.go 口径；
//   - 每挂载点恒发 fs_readonly；statfs 成功再发 inode_free；f_files>0 才发
//     inode_usage（f_files=0 不除零、不伪造）；
//   - 挂载点数超 maxMounts 截断并发 fs_mounts_truncated（如实计数）。
func BuildFsHealthMetrics(entries []MountEntry, statfs func(string) (FsStat, error), maxMounts int, tsNs int64) []*agent.Metric {
	if maxMounts <= 0 {
		maxMounts = DefaultFsHealthMaxMounts
	}
	var metrics []*agent.Metric
	var truncated int
	emitted := 0
	for _, e := range entries {
		// 伪文件系统过滤口径与 df.go 一致（对 fstype 与 source 同判：
		// df 输出首列对应 mountinfo 的 source）。
		if isPseudoFs(e.Fstype, e.Source) {
			continue
		}
		if emitted >= maxMounts {
			truncated++
			continue
		}
		emitted++

		tags := map[string]string{
			"mountpoint": truncTag(e.MountPoint),
			"fstype":     truncTag(e.Fstype),
		}
		// 只读状态来自 mountinfo ro 标志，不依赖 statfs 成功。
		ro := 0.0
		if e.ReadOnly {
			ro = 1
		}
		metrics = append(metrics, &agent.Metric{
			Name: MetricFsReadonly, NumValue: &ro, TsNs: uint64(tsNs), Tags: tags,
		})

		st, err := statfs(e.MountPoint)
		if err != nil {
			// statfs 失败（autofs 死挂载/竞态删除等）：只缺 inode 面，
			// 只读状态照常——不伪造 inode 读数。
			continue
		}
		// f_files=0（漏过滤的伪 fs 无 inode 记账）：不除零、不伪造——
		// inode 两指标一并缺席，只读状态已在上方照常输出。
		if st.Files > 0 {
			free := float64(st.Ffree)
			metrics = append(metrics, &agent.Metric{
				Name: MetricDiskInodeFree, NumValue: &free, TsNs: uint64(tsNs), Tags: tags,
			})
			usage := float64(st.Files-st.Ffree) / float64(st.Files) * 100.0
			// 与 df -i 同口径（IUsed/Inodes）；钳位到 [0,100] 防御伪 fs
			// 怪值（如 f_ffree > f_files），不是伪造读数。
			usage = clampPercent(usage)
			metrics = append(metrics, &agent.Metric{
				Name: MetricDiskInodeUsage, NumValue: &usage, TsNs: uint64(tsNs), Tags: tags,
			})
		}
	}
	if truncated > 0 {
		tv := float64(truncated)
		metrics = append(metrics, &agent.Metric{
			Name: MetricFsMountsTruncated, NumValue: &tv, TsNs: uint64(tsNs),
		})
	}
	return metrics
}

// isPseudoFs 伪文件系统过滤：沿用 df.go 现有口径（/dev/loop、tmpfs、udev、
// devtmpfs 前缀跳过）。df 首列是挂载源，mountinfo 侧对 fstype 与 source
// 同口径判断（如 snap 的 squashfs 挂载源为 /dev/loopX 即被过滤）。
func isPseudoFs(fstype, source string) bool {
	for _, s := range []string{fstype, source} {
		if strings.HasPrefix(s, "/dev/loop") ||
			strings.HasPrefix(s, "tmpfs") ||
			strings.HasPrefix(s, "udev") ||
			strings.HasPrefix(s, "devtmpfs") {
			return true
		}
	}
	return false
}

// ParseMountinfo 解析 /proc/self/mountinfo 文本（每行：
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
//
// 前 5 字段固定，第 6 字段为挂载选项，其后可选字段直到 "-" 分隔符；
// "-" 之后为 fstype / 挂载源 / 超级块选项。解析不出 "-" 的行跳过。
func ParseMountinfo(raw string) []MountEntry {
	var entries []MountEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue // 最短形态也需 9 字段（无可选字段）
		}
		sep := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+2 >= len(fields) {
			continue
		}
		entries = append(entries, MountEntry{
			MountPoint: unescapeMountPath(fields[4]),
			ReadOnly:   isReadOnlyOpts(fields[5]),
			Fstype:     unescapeMountPath(fields[sep+1]),
			Source:     unescapeMountPath(fields[sep+2]),
		})
	}
	return entries
}

// isReadOnlyOpts 判断挂载选项（逗号分隔）是否含独立 ro 标志（精确 token，
// 避免 rowait 之类误判；rw/relatime 等不受影响）。
func isReadOnlyOpts(opts string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == "ro" {
			return true
		}
	}
	return false
}

// unescapeMountPath 还原 mountinfo 的八进制转义（\040 space / \011 tab /
// \012 newline / \134 backslash，内核文档 Documentation/filesystems/proc.rst
// 口径）。非法转义原样保留（不猜测）。
func unescapeMountPath(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) {
			if oct, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(oct))
				i += 4
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// clampPercent 钳位到 [0,100]。
func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// truncTag 单标签值截断（有界标签纪律）。
func truncTag(s string) string {
	if len(s) > metricTagTrunc {
		return s[:metricTagTrunc]
	}
	return s
}
