package io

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

// IOTask 是 cgroup io 控制面采集任务（manage-agent#72）：
//
//   - io.max：blk-throttle 限速参数（rbps/wbps/riops/wiops）——盘不忙但任务
//     在排队的第一嫌疑现场；
//   - io.stat：逐设备完成计数（rbytes/wbytes/rios/wios/dbytes/dios）；
//   - io.cost.qos / io.cost.model：iocost 预算与成本信号（enable/水位/设备模型）。
//
// 只读 sysfs/cgroupfs 取证（无 eBPF）；文件缺失 = 显式 unsupported（返回错误
// 进自观测 success=0 + error），不伪造 0。
//
// 基数纪律（与 #69 归属引擎同口径）：cgroup 标签取根相对路径（根为 "/"），
// 单轮扫描上限 MaxGroups、发射上限 TopK（按 io 活跃度降序截断，根恒在），
// device 标签为解析后的盘名（解析失败回落 MAJ:MIN，仍是设备有界集）。
// 注意：这是**区间内有界**的标签集，容器 churn 下跨时间的并集由 TopK 收口；
// 逐容器精确归属待 #69 接入后再对齐 host/other 口径。
type IOTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// root 是 cgroup 挂载根（默认 /sys/fs/cgroup），测试可覆写为夹具目录。
	Root string
	// sysDevRoot 是设备号解析根（默认 /sys/dev/block）。测试可覆写为夹具
	// 目录实现确定性回落：真实 Linux 主机上 8:0 会被解析成 sda，测试期望
	// 的 MAJ:MIN 回落分支便不再成立（kernel-monitor 首次进 CI 矩阵暴露）。
	SysDevRoot string
}

// NewIOTask 创建 cgroup io 控制面采集任务。
func NewIOTask(cfg *config.AppConfig) *IOTask {
	return &IOTask{
		BaseTask: task.BaseTask{
			Name:     "io_control",
			Interval: cfg.IO.Interval,
		},
		cfg:        cfg,
		Root:       "/sys/fs/cgroup",
		SysDevRoot: "/sys/dev/block",
	}
}

// DoCollect 扫描 cgroup 树并产出 io 控制面指标。
func (t *IOTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	return t.Collect(uint64(ts.UnixNano()))
}

// collect 是可注入 root 的采集实现。
func (t *IOTask) Collect(tsNs uint64) ([]*agent.Metric, error) {
	if !utils.IsDirExist(t.Root) {
		return nil, fmt.Errorf("io unsupported: cgroup root %s not found", t.Root)
	}
	dirs := scanCgroupDirs(t.Root, t.cfg.IO.MaxGroups)

	// 逐 cgroup 解析四个文件；任一文件缺失只跳过该组合（正常：不是每个
	// cgroup 都配了 io 控制）。
	type cgroupIO struct {
		path  string // 根相对路径，根为 "/"
		stat  map[string]map[string]float64
		max   map[string]map[string]float64
		qos   map[string]float64
		model map[string]map[string]float64
		ios   int64 // 活跃度：rios+wios 之和，排序截断用
	}
	var all []cgroupIO
	for _, dir := range dirs {
		rel := relCgroupPath(t.Root, dir)
		c := cgroupIO{path: rel}
		if content, err := utils.ReadFile(filepath.Join(dir, "io.stat")); err == nil {
			c.stat = ParseIOStat(content)
			for _, fields := range c.stat {
				for _, k := range []string{"rios", "wios"} {
					if v, ok := fields[k]; ok {
						c.ios += int64(v)
					}
				}
			}
		}
		if content, err := utils.ReadFile(filepath.Join(dir, "io.max")); err == nil {
			c.max = ParseIOMax(content)
		}
		if content, err := utils.ReadFile(filepath.Join(dir, "io.cost.qos")); err == nil {
			c.qos = ParseIOCostQoS(content)
		}
		if content, err := utils.ReadFile(filepath.Join(dir, "io.cost.model")); err == nil {
			c.model = ParseIOCostModel(content)
		}
		if c.stat == nil && c.max == nil && c.qos == nil && c.model == nil {
			continue // 该 cgroup 没有任何 io 控制面数据
		}
		all = append(all, c)
	}

	if len(all) == 0 {
		// cgroup v1 / io 控制器未挂载：显式 unsupported，绝不产出 0 值
		return nil, fmt.Errorf("io unsupported: no cgroup io controller files under %s", t.Root)
	}

	// 根恒在 + 其余按 io 活跃度降序取 TopK-1（有界发射）
	sort.SliceStable(all, func(i, j int) bool {
		if (all[i].path == "/") != (all[j].path == "/") {
			return all[i].path == "/"
		}
		return all[i].ios > all[j].ios
	})
	topK := t.cfg.IO.TopK
	if topK <= 0 {
		topK = config.DefaultIOTopK
	}
	if len(all) > topK {
		all = all[:topK]
	}

	var out []*agent.Metric
	for _, c := range all {
		out = append(out, t.cgroupMetrics(c.path, c.stat, c.max, c.qos, c.model, tsNs)...)
	}
	return out, nil
}

// cgroupMetrics 把单个 cgroup 的四类数据转成指标。
func (t *IOTask) cgroupMetrics(
	path string,
	stat, max map[string]map[string]float64,
	qos map[string]float64,
	model map[string]map[string]float64,
	tsNs uint64,
) []*agent.Metric {
	var out []*agent.Metric
	add := func(name string, v float64, tags map[string]string) {
		val := v
		out = append(out, &agent.Metric{Name: name, NumValue: &val, TsNs: tsNs, Tags: tags})
	}

	// io.stat：逐设备完成计数（内核累计 → 字典标 counter）
	for majmin, fields := range stat {
		tags := map[string]string{"cgroup": path, "device": t.resolveDevice(majmin)}
		for _, key := range StatFields {
			if v, ok := fields[key]; ok {
				add("kernel_monitor.io.stat."+key, v, tags)
			}
		}
	}
	// io.max：限速参数（配置值 → gauge）
	for majmin, fields := range max {
		tags := map[string]string{"cgroup": path, "device": t.resolveDevice(majmin)}
		for _, key := range MaxFields {
			if v, ok := fields[key]; ok {
				add("kernel_monitor.io.max."+key, v, tags)
			}
		}
	}
	// io.cost.qos：cgroup 级（无 device 维度）
	if len(qos) > 0 {
		tags := map[string]string{"cgroup": path}
		for _, key := range QoSFields {
			if v, ok := qos[key]; ok {
				add("kernel_monitor.io.cost.qos."+key, v, tags)
			}
		}
	}
	// io.cost.model：逐设备成本模型
	for majmin, fields := range model {
		tags := map[string]string{"cgroup": path, "device": t.resolveDevice(majmin)}
		for _, key := range ModelFields {
			if v, ok := fields[key]; ok {
				add("kernel_monitor.io.cost.model."+key, v, tags)
			}
		}
	}
	return out
}

// 各文件导出的字段白名单（#72 采集范围表；未知键跳过，基数有界）。
var (
	StatFields  = []string{"rbytes", "wbytes", "rios", "wios", "dbytes", "dios"}
	MaxFields   = []string{"rbps", "wbps", "riops", "wiops"}
	QoSFields   = []string{"enable", "target_ns", "min_ns", "max_ns"}
	ModelFields = []string{"rbps", "wbps", "riops", "wiops"}
)

// ParseIOStat 解析 io.stat：`MAJ:MIN rbytes=... wbytes=... ...` 行。
// 纯函数：夹具化单测与字典对账用；只收 StatFields 已知键。
func ParseIOStat(content string) map[string]map[string]float64 {
	return parseDevKVLines(content, StatFields)
}

// ParseIOMax 解析 io.max：`MAJ:MIN rbps=max wbps=... ...` 行。
// "max" 表示不限速：内核原样给出，我们如实记为 0（无限速）？——不：
// 原文语义是「无限制」，记 0 会与「限速为 0」混淆，故跳过该键
// （限速面只报**实际限速值**，max = 未限速 = 该指标缺席）。
func ParseIOMax(content string) map[string]map[string]float64 {
	allowed := map[string]bool{}
	for _, k := range MaxFields {
		allowed[k] = true
	}
	res := map[string]map[string]float64{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		majmin := fields[0]
		got := map[string]float64{}
		for _, tok := range fields[1:] {
			kv := strings.SplitN(tok, "=", 2)
			if len(kv) != 2 || kv[1] == "max" || !allowed[kv[0]] {
				continue // "max" = 不限速，缺席即未限速；未知键跳过
			}
			v, err := strconv.ParseFloat(kv[1], 64)
			if err != nil {
				continue
			}
			got[kv[0]] = v
		}
		if len(got) > 0 {
			res[majmin] = got
		}
	}
	return res
}

// ParseIOCostQoS 解析 io.cost.qos 两行：
//
//	ctrl enable=1 target=50000000 grp=cost.model
//	rpct=0.000 rlat=70000 wpct=0.000 wlat=70000 min=10000 max=4000000
//
// 导出 enable（0/1）、target_ns/min_ns/max_ns（内核 ns 口径如实不换算）。
// `ctrl disable` 形态记 enable=0、其余缺席。
func ParseIOCostQoS(content string) map[string]float64 {
	res := map[string]float64{}
	for _, line := range strings.Split(content, "\n") {
		for _, tok := range strings.Fields(line) {
			switch {
			case tok == "enable=1":
				res["enable"] = 1
			case tok == "disable":
				res["enable"] = 0
			default:
				kv := strings.SplitN(tok, "=", 2)
				if len(kv) != 2 {
					continue
				}
				v, err := strconv.ParseFloat(kv[1], 64)
				if err != nil {
					continue
				}
				switch kv[0] {
				case "target":
					res["target_ns"] = v
				case "min":
					res["min_ns"] = v
				case "max":
					res["max_ns"] = v
				}
			}
		}
	}
	if len(res) == 0 {
		return nil
	}
	return res
}

// ParseIOCostModel 解析 io.cost.model：
//
//	ctrl none            ← 控制行，跳过
//	4:0 rbps=16777216 wbps=... riops=... wiops=...
//
// 纯函数：夹具化单测与字典对账用。
func ParseIOCostModel(content string) map[string]map[string]float64 {
	res := map[string]map[string]float64{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == "ctrl" {
			continue
		}
		got := map[string]float64{}
		for _, tok := range fields[1:] {
			kv := strings.SplitN(tok, "=", 2)
			if len(kv) != 2 {
				continue
			}
			v, err := strconv.ParseFloat(kv[1], 64)
			if err != nil {
				continue
			}
			got[kv[0]] = v
		}
		if len(got) > 0 {
			res[fields[0]] = got
		}
	}
	return res
}

// parseDevKVLines 解析 `MAJ:MIN key=value ...` 形态的行，只收 allow 中的键。
func parseDevKVLines(content string, allow []string) map[string]map[string]float64 {
	allowed := map[string]bool{}
	for _, k := range allow {
		allowed[k] = true
	}
	res := map[string]map[string]float64{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		got := map[string]float64{}
		for _, tok := range fields[1:] {
			kv := strings.SplitN(tok, "=", 2)
			if len(kv) != 2 || !allowed[kv[0]] {
				continue
			}
			v, err := strconv.ParseFloat(kv[1], 64)
			if err != nil {
				continue
			}
			got[kv[0]] = v
		}
		if len(got) > 0 {
			res[fields[0]] = got
		}
	}
	return res
}

// scanCgroupDirs 从 root 广度优先扫描目录，最多返回 max 个（含 root），
// 防目录爆炸（与 os-monitor cgroup throttle 的 MaxGroups 同纪律）。
func scanCgroupDirs(root string, max int) []string {
	if max <= 0 {
		max = config.DefaultIOMaxGroups
	}
	out := []string{root}
	queue := []string{root}
	for len(queue) > 0 && len(out) < max {
		cur := queue[0]
		queue = queue[1:]
		entries, err := os.ReadDir(cur)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			child := filepath.Join(cur, e.Name())
			out = append(out, child)
			queue = append(queue, child)
			if len(out) >= max {
				break
			}
		}
	}
	return out
}

// relCgroupPath 计算根相对路径（根自身为 "/"，如 /docker/abc）。
func relCgroupPath(root, dir string) string {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." {
		return "/"
	}
	return "/" + filepath.ToSlash(rel)
}

// resolveDevice 把 MAJ:MIN 解析成盘名（sysDevRoot/<maj:min> 符号链接），
// 解析失败回落 MAJ:MIN 原文——仍是设备有界集，不引入新维度。
func (t *IOTask) resolveDevice(majmin string) string {
	target, err := os.Readlink(filepath.Join(t.SysDevRoot, majmin))
	if err != nil {
		return majmin
	}
	return filepath.Base(target)
}
