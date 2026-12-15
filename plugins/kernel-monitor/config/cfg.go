package config

import (
	"os"
	"regexp"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
	"gopkg.in/yaml.v3"
)

// AppConfig 是 kernel-monitor 插件的配置结构（manage-agent#70/#72）。
//
// 各采集器 interval <= 0 表示关闭；缺省值在 NewAppConfig 里补齐。
// filters 是逐采集器的字段 include/exclude 正则过滤（#76）：key 为采集器名
// （vmstat/memory_events/sockstat/netstat），匹配的是**源文件里的字段名**
// （如 vmstat 的 nr_free_pages、netstat 的 ActiveOpens、sockstat 的 tcp.mem）。
type AppConfig struct {
	App struct {
		TickInterval int    `yaml:"tick_interval"` // 采集间隔（秒）
		PushInterval int    `yaml:"push_interval"` // 推送间隔（秒）
		LogLevel     string `yaml:"log_level"`     // 日志级别
	} `yaml:"app"`

	// Kernel 内核内存压力面（#70）。
	Kernel struct {
		Vmstat struct {
			Interval int `yaml:"interval"` // /proc/vmstat 采集间隔（秒）
		} `yaml:"vmstat"`
		Buddyinfo struct {
			Interval int `yaml:"interval"` // /proc/buddyinfo 采集间隔（秒）
		} `yaml:"buddyinfo"`
		MemoryEvents struct {
			Interval int `yaml:"interval"` // cgroup memory.events 采集间隔（秒）
		} `yaml:"memory_events"`
	} `yaml:"kernel"`

	// Net 内核网络压力面（#70）。
	Net struct {
		Sockstat struct {
			Interval int `yaml:"interval"` // /proc/net/sockstat 采集间隔（秒）
		} `yaml:"sockstat"`
		Netstat struct {
			Interval int `yaml:"interval"` // /proc/net/netstat 采集间隔（秒）
		} `yaml:"netstat"`
		TcpMemory struct {
			Interval int `yaml:"interval"` // TCP 内存水位采集间隔（秒）
		} `yaml:"tcp_memory"`

		// 以下四个网络设备深度补面（#85）各自独立 enabled 开关，默认 false：
		// 未开启不注册任务、零读文件、零序列；开启后按节点角色显式打开。
		Conntrack struct {
			Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
			Interval int  `yaml:"interval"` // 采集间隔（秒）
		} `yaml:"conntrack"`
		Qdisc struct {
			Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
			Interval int  `yaml:"interval"` // 采集间隔（秒）
		} `yaml:"qdisc"`
		HwDrop struct {
			Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
			Interval int  `yaml:"interval"` // 采集间隔（秒）
		} `yaml:"hw_drop"`
		RdmaLink struct {
			Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
			Interval int  `yaml:"interval"` // 采集间隔（秒）
		} `yaml:"rdma_link"`

		// NetDevLink 网卡链路层健康（#92，sysfs 纯读，与 #85 的队列/丢包面
		// 互补）：speed/duplex/operstate/carrier/carrier_changes/mtu +
		// bond 拓扑。**默认 false**：接口数 × ~6 条 + bond 数 × 4 条新增
		// 序列，按节点角色（物理网卡多/Bond 节点）显式开；未开启零读 sysfs
		// 零序列。
		NetDevLink struct {
			Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
			Interval int  `yaml:"interval"` // 采集间隔（秒）
		} `yaml:"netdev_link"`
	} `yaml:"net"`

	// IO cgroup io 控制面（#72：io.max 限速参数 / io.stat 计数 / io.cost 成本信号）。
	IO struct {
		Interval int `yaml:"interval"` // 采集间隔（秒）；<=0 关闭
		// TopK 单轮发射的 cgroup 上限（按 io 活跃度降序截断，0 → 包内默认 16）：
		// cgroup 标签基数的硬上限，与 #69 归属引擎未接入前的基数纪律一致。
		TopK int `yaml:"top_k"`
		// MaxGroups 单轮扫描的 cgroup 目录上限（0 → 包内默认 512）。
		MaxGroups int `yaml:"max_groups"`
	} `yaml:"io"`

	// Pressure PSI 压力失速面（#79）：/proc/pressure/{cpu,memory,io} 的
	// some/full × avg10/avg300/avg_total。**独立 enabled 开关，默认 false**：
	// 采集本身开销极低，但全节点开启会让控制面指标序列 +15/节点（cpu 无
	// full 行，全集 15 项）——基数增量是运维决策而非采集器决策，故不随
	// 插件默认出数；enabled=true 且 interval>0 才注册任务。
	Pressure struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"pressure"`

	// Timex 时间同步状态（#87）：adjtimex(2) 的 offset/freq/maxerror/
	// esterror/status(sync)/tick/jitter，7 条宿主级序列。**默认 false**：
	// 不是所有节点都跑 NTP/chrony（离线/边缘节点可能刻意不同步），按运维
	// 策略显式开；未开启零 syscall 零序列。
	Timex struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"timex"`

	// Cpufreq CPU 调频状态（#91）：cpu*/cpufreq 的 scaling_cur_freq /
	// scaling_max_freq / scaling_governor，CPU 数 × 2~3 条序列（cpu 标签
	// 有界）。**默认 false**：VM/容器/无调频驱动环境天生不支持；核数多的
	// 节点序列增量明显，按节点角色显式开；未开启零读 sysfs 零序列。
	Cpufreq struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"cpufreq"`

	// HostBasics 宿主基础计数（#93）：file-nr/file-max、熵池、tainted、
	// procs_running/blocked、forks、pid_max，常量 9 条宿主级序列。**默认
	// false**：开销可忽略但按「新能力默认关」纪律走开关，按节点角色/运维
	// 模板显式开；未开启零读文件零序列。
	HostBasics struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"host_basics"`

	// Numa NUMA 内存面（#94）：node*/meminfo 白名单 16 字段 + zoneinfo
	// 水位/pgscan 11 字段，序列 = node×字段 + node×zone×字段（4 节点机约
	// 百条级，有界但显著）。**默认 false**：多 NUMA 大内存机型才需要，
	// 按节点角色显式开；未开启零读 sysfs/procfs 零序列。
	Numa struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"numa"`

	// Softnet 网络软中断面（#90）：/proc/net/softnet_stat 每 CPU 六列 +
	// /proc/softirqs 每向量每 CPU 计数，序列 = CPU 数 ×（6+10）。**默认
	// false**：大核数节点基数明显（96 核 ≈ 1500 条），只对高网络负载节点
	//（网关/负载均衡/高包量）有诊断价值——按节点角色显式开；未开启零读
	// proc 文件零序列。
	Softnet struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"softnet"`

	// Delayacct 任务延时核算（#86）：taskstats generic netlink 逐任务累计
	// → 窗口差分 → 宿主 + 容器行（8 资源 × (1+容器数)，有界）。**默认
	// false**：task_delayacct 是内核级开关（运行时开启只对新任务生效）、
	// 每轮逐任务 netlink 查询有成本——按节点角色（业务关键节点）显式开；
	// 未开启不建 netlink socket、不遍历任务，零开销零序列。
	Delayacct struct {
		Enabled  bool `yaml:"enabled"`   // 默认 false；显式开启
		Interval int  `yaml:"interval"`  // 采集间隔（秒）
		MaxTasks int  `yaml:"max_tasks"` // 单轮查询任务数上限（0 → 默认 2048）
	} `yaml:"delayacct"`

	// ContainerAttribution 容器归属（#82，复用 #69 归属引擎）：
	// **默认 false**——未开启时各 collector 行为与现状逐字段一致，不扫
	// 容器 cgroup、不读 /proc/<pid>/net，零增量开销零新序列；开启后各
	// collector 增容器行（序列增量 = 容器数 × 字段数，运维按节点角色决策）。
	ContainerAttribution struct {
		Enabled   bool `yaml:"enabled"`    // 默认 false；显式开启
		TopK      int  `yaml:"top_k"`      // 逐 collector 容器行上限（0 → 默认 16）
		MaxGroups int  `yaml:"max_groups"` // 单轮扫描 cgroup 目录上限（0 → 默认 512）
		MaxDepth  int  `yaml:"max_depth"`  // 扫描深度上限（0 → 默认 8）
	} `yaml:"container_attribution"`

	// Filters 逐采集器字段过滤（#76），缺省不过滤（各采集器自带默认白名单
	// 的见各自 New 构造函数：配置 included 覆盖默认白名单，excluded 叠加）。
	Filters map[string]matcher.FilterSpec `yaml:"filters"`
}

// 包内默认值。
const (
	DefaultTickInterval = 10 // 采集 tick 缺省 10s
	DefaultPushInterval = 60 // 推送缺省 60s
	DefaultIOTopK       = 16 // io 面单轮 cgroup 发射上限
	DefaultIOMaxGroups  = 512

	// DefaultPressureInterval 是 PSI 开启时的缺省采集间隔（#79）：
	// 仅在 pressure.enabled=true 且未配置 interval 时生效。
	DefaultPressureInterval = 10

	// DefaultTimexInterval 是 timex 开启时的缺省采集间隔（#87）：
	// 仅在 timex.enabled=true 且未配置 interval 时生效。
	DefaultTimexInterval = 10

	// DefaultCpufreqInterval 是 cpufreq 开启时的缺省采集间隔（#91）：
	// 仅在 cpufreq.enabled=true 且未配置 interval 时生效。
	DefaultCpufreqInterval = 10

	// DefaultHostBasicsInterval 是 host_basics 开启时的缺省采集间隔（#93）：
	// 仅在 host_basics.enabled=true 且未配置 interval 时生效。
	DefaultHostBasicsInterval = 10

	// DefaultNumaInterval 是 numa 开启时的缺省采集间隔（#94）：
	// 仅在 numa.enabled=true 且未配置 interval 时生效。
	DefaultNumaInterval = 10

	// DefaultSoftnetInterval 是 softnet 开启时的缺省采集间隔（#90）：
	// 仅在 softnet.enabled=true 且未配置 interval 时生效。
	DefaultSoftnetInterval = 10

	// DefaultDelayacctInterval 是 delayacct 开启时的缺省采集间隔（#86，
	// issue 建议 15s）：仅在 delayacct.enabled=true 且未配置 interval 时生效。
	DefaultDelayacctInterval = 15

	// DefaultDelayacctMaxTasks 是 delayacct 单轮查询任务数上限缺省值（#86）：
	// /proc 任务数的有界遍历预算，防任务数爆炸拖垮采集。
	DefaultDelayacctMaxTasks = 2048

	// DefaultNetDevLinkInterval 是网卡链路层健康（#92 netdev_link）开启时的
	// 缺省采集间隔：仅在 enabled=true 且未配置 interval 时生效。
	DefaultNetDevLinkInterval = 10

	// DefaultNetExtInterval 是网络设备深度补面（#85：conntrack/qdisc/
	// hw_drop/rdma_link）开启时的缺省采集间隔：仅在 enabled=true 且未配置
	// interval 时生效。
	DefaultNetExtInterval = 10

	// 容器归属（#82）基数硬上限缺省值，对齐 #69 归属引擎。
	DefaultContainerTopK      = 16
	DefaultContainerMaxGroups = 512
	DefaultContainerMaxDepth  = 8
)

// NewAppConfig 从配置文件创建配置对象并补齐缺省值。
func NewAppConfig(path string) (*AppConfig, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg AppConfig
	if err := yaml.Unmarshal(content, &cfg); err != nil {
		return nil, err
	}

	if cfg.App.TickInterval == 0 {
		cfg.App.TickInterval = DefaultTickInterval
	}
	if cfg.App.PushInterval == 0 {
		cfg.App.PushInterval = DefaultPushInterval
	}
	if cfg.IO.TopK <= 0 {
		cfg.IO.TopK = DefaultIOTopK
	}
	if cfg.IO.MaxGroups <= 0 {
		cfg.IO.MaxGroups = DefaultIOMaxGroups
	}
	if cfg.Pressure.Enabled && cfg.Pressure.Interval <= 0 {
		cfg.Pressure.Interval = DefaultPressureInterval
	}
	if cfg.Timex.Enabled && cfg.Timex.Interval <= 0 {
		cfg.Timex.Interval = DefaultTimexInterval
	}
	if cfg.Cpufreq.Enabled && cfg.Cpufreq.Interval <= 0 {
		cfg.Cpufreq.Interval = DefaultCpufreqInterval
	}
	if cfg.HostBasics.Enabled && cfg.HostBasics.Interval <= 0 {
		cfg.HostBasics.Interval = DefaultHostBasicsInterval
	}
	if cfg.Numa.Enabled && cfg.Numa.Interval <= 0 {
		cfg.Numa.Interval = DefaultNumaInterval
	}
	if cfg.Net.NetDevLink.Enabled && cfg.Net.NetDevLink.Interval <= 0 {
		cfg.Net.NetDevLink.Interval = DefaultNetDevLinkInterval
	}
	if cfg.Softnet.Enabled && cfg.Softnet.Interval <= 0 {
		cfg.Softnet.Interval = DefaultSoftnetInterval
	}
	if cfg.Delayacct.Enabled && cfg.Delayacct.Interval <= 0 {
		cfg.Delayacct.Interval = DefaultDelayacctInterval
	}
	if cfg.Delayacct.MaxTasks <= 0 {
		cfg.Delayacct.MaxTasks = DefaultDelayacctMaxTasks
	}
	if cfg.Net.Conntrack.Enabled && cfg.Net.Conntrack.Interval <= 0 {
		cfg.Net.Conntrack.Interval = DefaultNetExtInterval
	}
	if cfg.Net.Qdisc.Enabled && cfg.Net.Qdisc.Interval <= 0 {
		cfg.Net.Qdisc.Interval = DefaultNetExtInterval
	}
	if cfg.Net.HwDrop.Enabled && cfg.Net.HwDrop.Interval <= 0 {
		cfg.Net.HwDrop.Interval = DefaultNetExtInterval
	}
	if cfg.Net.RdmaLink.Enabled && cfg.Net.RdmaLink.Interval <= 0 {
		cfg.Net.RdmaLink.Interval = DefaultNetExtInterval
	}
	if cfg.ContainerAttribution.TopK <= 0 {
		cfg.ContainerAttribution.TopK = DefaultContainerTopK
	}
	if cfg.ContainerAttribution.MaxGroups <= 0 {
		cfg.ContainerAttribution.MaxGroups = DefaultContainerMaxGroups
	}
	if cfg.ContainerAttribution.MaxDepth <= 0 {
		cfg.ContainerAttribution.MaxDepth = DefaultContainerMaxDepth
	}
	return &cfg, nil
}

// BuildFilter 构造某采集器的字段过滤器（#76）：
//   - 配置 included 为空时回落到采集器代码内的默认白名单（精简集先行，
//     全集显式配置开——`included: [".*"]`）。默认白名单是**精确字段名单**，
//     自动加 ^...$ 锚点（字段名作子串正则会误放行，如 nr_dirty 命中
//     nr_dirty_background_threshold）；配置自带的正则按原样使用（子串语义）；
//   - excluded 直接叠加（命中即拒绝，优先于 included）；
//   - 坏正则 fail-open：打日志、返回 nil（不裁剪），不打断采集。
func (c *AppConfig) BuildFilter(collector string, defaultInclude []string) *matcher.Filter {
	spec := c.Filters[collector]
	incl := spec.Included
	if len(incl) == 0 && len(defaultInclude) > 0 {
		incl = make([]string, 0, len(defaultInclude))
		for _, field := range defaultInclude {
			incl = append(incl, "^"+regexp.QuoteMeta(field)+"$")
		}
	}
	f, err := matcher.New(incl, spec.Excluded)
	if err != nil {
		logger.Error("Invalid filter config for %s: %v (collector runs unfiltered)", collector, err)
		return nil
	}
	if len(incl) == 0 && len(spec.Excluded) == 0 {
		return nil // 无白名单无黑名单：全放行
	}
	return f
}
