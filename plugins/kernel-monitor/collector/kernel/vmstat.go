package kernel

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/attrib"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// DefaultVmstatFields 是 /proc/vmstat 的默认白名单精简集（#70 D1 选项 A：
// vmstat ~25 常用字段先行，全集经 filters 配置显式打开）。
// 单位纪律：页数/事件数如实导出，不换算（见 docs/metrics-help.csv）。
var DefaultVmstatFields = []string{
	"nr_free_pages", "nr_inactive_anon", "nr_active_anon",
	"nr_inactive_file", "nr_active_file", "nr_unevictable", "nr_mlock",
	"nr_shmem", "nr_slab_reclaimable", "nr_slab_unreclaimable",
	"nr_page_table", "nr_dirty", "nr_writeback",
	"pgfault", "pgmajfault", "pgpgin", "pgpgout", "pswpin", "pswpout",
	"pgsteal_kswapd", "pgsteal_direct", "pgscan_kswapd", "pgscan_direct",
	"allocstall", "thp_fault_alloc",
}

// ContainerVmstatMapping 是宿主 vmstat 白名单字段到容器 cgroup
// memory.stat 字段的映射（#82）：按 StatKeys 顺序取第一个存在的键
// （v2 新键在前、v1 旧键回落）；两边都没有的字段该容器行缺席——绝不
// 伪造 0。Unit 是容器行字典单位（memory.stat 字节值如实不换算）。
type ContainerVmstatMapping struct {
	Field    string
	StatKeys []string
	Unit     string
}

// ContainerVmstatMappings 是容器 vmstat 行导出的字段映射全集（有界、
// 与字典行同步；字典漂移门用此表生成夹具）。
var ContainerVmstatMappings = []ContainerVmstatMapping{
	{Field: "nr_inactive_anon", StatKeys: []string{"inactive_anon"}, Unit: "bytes"},
	{Field: "nr_active_anon", StatKeys: []string{"active_anon"}, Unit: "bytes"},
	{Field: "nr_inactive_file", StatKeys: []string{"inactive_file"}, Unit: "bytes"},
	{Field: "nr_active_file", StatKeys: []string{"active_file"}, Unit: "bytes"},
	{Field: "nr_unevictable", StatKeys: []string{"unevictable"}, Unit: "bytes"},
	{Field: "nr_shmem", StatKeys: []string{"shmem"}, Unit: "bytes"},
	{Field: "nr_slab_reclaimable", StatKeys: []string{"slab_reclaimable"}, Unit: "bytes"},
	{Field: "nr_slab_unreclaimable", StatKeys: []string{"slab_unreclaimable"}, Unit: "bytes"},
	{Field: "nr_page_table", StatKeys: []string{"pagetables"}, Unit: "bytes"},
	{Field: "nr_dirty", StatKeys: []string{"file_dirty", "dirty"}, Unit: "bytes"},
	{Field: "nr_writeback", StatKeys: []string{"file_writeback", "writeback"}, Unit: "bytes"},
	{Field: "pgfault", StatKeys: []string{"pgfault"}, Unit: "events"},
	{Field: "pgmajfault", StatKeys: []string{"pgmajfault"}, Unit: "events"},
	{Field: "thp_fault_alloc", StatKeys: []string{"thp_fault_alloc"}, Unit: "events"},
}

// VmstatTask 是 /proc/vmstat 采集任务（内核内存压力面，#70）。
type VmstatTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// ProcPath 是 /proc/vmstat 的路径，测试可覆写为夹具文件。
	ProcPath string
	// ContainerBase 是 cgroup 挂载根（测试可覆写；默认 /sys/fs/cgroup）。
	ContainerBase string
}

// NewVmstatTask 创建 /proc/vmstat 采集任务。
func NewVmstatTask(cfg *config.AppConfig) *VmstatTask {
	return &VmstatTask{
		BaseTask: task.BaseTask{
			Name:     "vmstat",
			Interval: cfg.Kernel.Vmstat.Interval,
		},
		cfg:           cfg,
		filter:        cfg.BuildFilter("vmstat", DefaultVmstatFields),
		ProcPath:      "/proc/vmstat",
		ContainerBase: "/sys/fs/cgroup",
	}
}

// DoCollect 读取 /proc/vmstat 并按白名单/过滤器产出指标。
func (t *VmstatTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.ProcPath)
	if err != nil {
		return nil, err
	}
	fields, err := ParseVmstat(content)
	if err != nil {
		return nil, err
	}
	tsNs := uint64(ts.UnixNano())
	out := t.ToMetrics(fields, tsNs)
	// 容器行（#82）：memory.stat 白名单字段映射；开关默认关零读文件。
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		dir := attrib.Dir(e)
		if dir == "" {
			continue
		}
		raw, err := utils.ReadFile(filepath.Join(dir, "memory.stat"))
		if err != nil {
			continue
		}
		out = append(out, t.toContainerMetrics(ParseMemoryStat(raw), attrib.Tags(e.Attr), tsNs)...)
	}
	return out, nil
}

// ParseMemoryStat 解析 cgroup memory.stat（`<key> <bytes-or-count>` 行）。
// 纯函数：夹具化单测与字典对账用。
func ParseMemoryStat(content string) map[string]uint64 {
	res := map[string]uint64{}
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}
		v, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		res[parts[0]] = v
	}
	return res
}

// toContainerMetrics 按 ContainerVmstatMappings 把 memory.stat 字段映射成
// kernel_monitor.container.vmstat.<field>（命中第一个存在的 StatKeys；
// 缺字段缺席不伪造 0）。过滤键与宿主行同为 vmstat 字段名。
func (t *VmstatTask) toContainerMetrics(stat map[string]uint64, tags map[string]string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, m := range ContainerVmstatMappings {
		if !t.filter.Allow(m.Field) {
			continue
		}
		var v uint64
		found := false
		for _, key := range m.StatKeys {
			if got, ok := stat[key]; ok {
				v, found = got, true
				break
			}
		}
		if !found {
			continue
		}
		val := float64(v)
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.container.vmstat." + m.Field,
			NumValue: &val,
			TsNs:     tsNs,
			Tags:     tags,
		})
	}
	return out
}

// ParseVmstat 解析 /proc/vmstat 文本为 字段名 → 值。
// 纯函数：夹具化单测与字典对账用。
func ParseVmstat(content string) (map[string]uint64, error) {
	res := map[string]uint64{}
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}
		v, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		res[parts[0]] = v
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("vmstat: no valid fields")
	}
	return res, nil
}

// toMetrics 把过滤器放行的字段转成指标（遍历解析出的全部字段：
// 默认白名单在 BuildFilter 里以锚点正则生效，配置 included: [".*"] 可扩到全集）。
// 指标名：kernel_monitor.vmstat.<field>；无标签（host 级有界字段集）。
// 内核版本缺字段时该指标缺席——不伪造 0。
func (t *VmstatTask) ToMetrics(fields map[string]uint64, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for name, v := range fields {
		if !t.filter.Allow(name) {
			continue
		}
		val := float64(v)
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.vmstat." + name,
			NumValue: &val,
			TsNs:     tsNs,
		})
	}
	return out
}
