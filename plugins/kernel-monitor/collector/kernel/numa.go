package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// DefaultNumaMeminfoFields 是 node*/meminfo 的默认白名单（#94 D1-A）：
// 16 个内存分类字段，序列 = node 数 × 字段数（有界）；字段名原样透传
// （CamelCase，与 sysfs 文件一致）。单位 kB 不换算（对齐 vmstat「如实导出」
// 纪律，见 docs/metrics-help.csv）。
var DefaultNumaMeminfoFields = []string{
	"MemTotal", "MemFree", "MemUsed",
	"ActiveAnon", "InactiveAnon", "ActiveFile", "InactiveFile",
	"Unevictable", "Shmem", "AnonPages", "FilePages",
	"Slab", "SlabReclaimable", "SlabUnreclaimable",
	"PageTables", "Dirty",
}

// DefaultZoneinfoFields 是 /proc/zoneinfo 逐 node/zone 的白名单（#94）：
// 水位 min/low/high、空闲/容量、pgscan/pgsteal。老内核缺 pgscan_* 字段时
// 该字段缺席不伪造 0。
var DefaultZoneinfoFields = []string{
	"pages_free", "min", "low", "high", "managed", "spanned", "present",
	"pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct",
}

// numaMeminfoSample 是 node*/meminfo 解析出的单个字段样本。
type numaMeminfoSample struct {
	Node  int
	Field string
	KB    uint64
}

// numaZoneSample 是 /proc/zoneinfo 解析出的单个字段样本。
type numaZoneSample struct {
	Node  int
	Zone  string
	Field string
	Value uint64
}

// NumaTask 是 NUMA 内存面采集任务（manage-agent#94）：
// /sys/devices/system/node/node*/meminfo（逐节点内存分类）+
// /proc/zoneinfo（逐 node/zone 水位与 pgscan）。
//
// 开关：numa.enabled 默认 false（未开启不注册任务、零读文件、零序列）；
// 开启后序列 = node 数 × meminfo 字段 + node×zone 数 × zoneinfo 字段
// （4 节点机约百条级，有界但显著）——多 NUMA 大内存机型才需要，按节点角色开。
// /sys/devices/system/node 缺失（UMA 机/容器）→ 结构化 unsupported；
// 单节点机 node0 照常（D3-A）。
type NumaTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysNodeDir 与 ProcZoneinfoPath 测试可覆写为夹具。
	SysNodeDir       string // 默认 /sys/devices/system/node
	ProcZoneinfoPath string // 默认 /proc/zoneinfo
}

// NewNumaTask 创建 numa 采集任务（调用方保证 enabled+interval）。
func NewNumaTask(cfg *config.AppConfig) *NumaTask {
	return &NumaTask{
		BaseTask: task.BaseTask{
			Name:     "numa",
			Interval: cfg.Numa.Interval,
		},
		cfg:              cfg,
		SysNodeDir:       "/sys/devices/system/node",
		ProcZoneinfoPath: "/proc/zoneinfo",
	}
}

// DoCollect 读 node*/meminfo 与 zoneinfo 并产出逐节点/逐 zone 指标。
func (t *NumaTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	entries, err := os.ReadDir(t.SysNodeDir)
	if err != nil {
		return nil, fmt.Errorf("numa unsupported: %s: %w", t.SysNodeDir, err)
	}
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric

	// 逐节点 meminfo：node 目录按序遍历，产出稳定（node 标签有界）。
	var nodes []int
	for _, e := range entries {
		if n, ok := parseNodeName(e.Name()); ok {
			nodes = append(nodes, n)
		}
	}
	sort.Ints(nodes)
	meminfoFilter := allowSet(DefaultNumaMeminfoFields)
	for _, n := range nodes {
		raw, err := utils.ReadFile(filepath.Join(t.SysNodeDir, fmt.Sprintf("node%d", n), "meminfo"))
		if err != nil {
			continue // 单节点缺文件：该节点行缺席，不伪造
		}
		for _, s := range ParseNodeMeminfo(raw) {
			if !meminfoFilter[s.Field] {
				continue
			}
			val := float64(s.KB)
			out = append(out, &agent.Metric{
				Name: "kernel_monitor.numa.meminfo." + s.Field, NumValue: &val,
				TsNs: tsNs, Tags: map[string]string{"node": strconv.Itoa(s.Node)},
			})
		}
	}

	// zoneinfo：逐 node/zone 水位；文件缺失 → zone 行整体缺席（node 行照常）。
	if raw, err := utils.ReadFile(t.ProcZoneinfoPath); err == nil {
		zoneFilter := allowSet(DefaultZoneinfoFields)
		for _, s := range ParseZoneinfo(raw) {
			if !zoneFilter[s.Field] {
				continue
			}
			val := float64(s.Value)
			out = append(out, &agent.Metric{
				Name: "kernel_monitor.zoneinfo." + s.Field, NumValue: &val,
				TsNs: tsNs,
				Tags: map[string]string{"node": strconv.Itoa(s.Node), "zone": s.Zone},
			})
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("numa unsupported: no node meminfo readable under %s (and zoneinfo %s unreadable)",
			t.SysNodeDir, t.ProcZoneinfoPath)
	}
	return out, nil
}

// parseNodeName 解析 sysfs 目录名 nodeN。
func parseNodeName(name string) (int, bool) {
	if !strings.HasPrefix(name, "node") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(name, "node"))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// allowSet 构造精确字段集合（白名单成员）。
func allowSet(fields []string) map[string]bool {
	set := make(map[string]bool, len(fields))
	for _, f := range fields {
		set[f] = true
	}
	return set
}

// ParseNodeMeminfo 解析 node*/meminfo 文本为逐字段样本。
// 行形态兼容两种内核布局：`Node 0 MemTotal:  16332000 kB`（现代）与
// `Node 0 Node 0 Total: MemTotal: 16332000 kB`（旧版前缀）——取倒数第 3 段
// 去冒号为字段名、倒数第 2 段为数值；无 kB 后缀或非数值行跳过。
// 纯函数：夹具化单测与字典对账用。
func ParseNodeMeminfo(content string) []numaMeminfoSample {
	var res []numaMeminfoSample
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "Node" {
			continue
		}
		node, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(fields[len(fields)-3], ":")
		v, err := strconv.ParseUint(fields[len(fields)-2], 10, 64)
		if err != nil || name == "" {
			continue
		}
		res = append(res, numaMeminfoSample{Node: node, Field: name, KB: v})
	}
	return res
}

// ParseZoneinfo 解析 /proc/zoneinfo 文本为逐 node/zone/字段样本。
// 区块头 `Node 0, zone      DMA32` 开启新 zone；字段行为缩进的两段或三段
// 形态（`min      1286`、`pages free     397734`），末段为数值、名称段以下
// 划线连接（pages free → pages_free）。数值行之外的区块内容（protection、
// cpu、pagesets 等）按白名单外自然跳过。
// 纯函数：夹具化单测与字典对账用。
func ParseZoneinfo(content string) []numaZoneSample {
	var out []numaZoneSample
	curNode, curZone := -1, ""
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Node" && len(fields) >= 3 && strings.HasSuffix(fields[1], ",") {
			node, err := strconv.Atoi(strings.TrimSuffix(fields[1], ","))
			if err != nil {
				continue
			}
			curNode, curZone = node, fields[len(fields)-1]
			continue
		}
		if curNode < 0 || curZone == "" {
			continue
		}
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[len(fields)-1], 10, 64)
		if err != nil {
			continue // protection: (0, 0) 等非数值行
		}
		name := strings.Join(fields[:len(fields)-1], "_")
		if name == "" {
			continue
		}
		out = append(out, numaZoneSample{Node: curNode, Zone: curZone, Field: name, Value: v})
	}
	return out
}
