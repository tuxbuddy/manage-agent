package kernel

import (
	"fmt"
	"strconv"
	"strings"
	"time"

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

// VmstatTask 是 /proc/vmstat 采集任务（内核内存压力面，#70）。
type VmstatTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// procPath 是 /proc/vmstat 的路径，测试可覆写为夹具文件。
	procPath string
}

// NewVmstatTask 创建 /proc/vmstat 采集任务。
func NewVmstatTask(cfg *config.AppConfig) *VmstatTask {
	return &VmstatTask{
		BaseTask: task.BaseTask{
			Name:     "vmstat",
			Interval: cfg.Kernel.Vmstat.Interval,
		},
		cfg:      cfg,
		filter:   cfg.BuildFilter("vmstat", DefaultVmstatFields),
		procPath: "/proc/vmstat",
	}
}

// DoCollect 读取 /proc/vmstat 并按白名单/过滤器产出指标。
func (t *VmstatTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.procPath)
	if err != nil {
		return nil, err
	}
	fields, err := ParseVmstat(content)
	if err != nil {
		return nil, err
	}
	return t.ToMetrics(fields, uint64(ts.UnixNano())), nil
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
