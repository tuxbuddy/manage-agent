package collector

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/io"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/kernel"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/net"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// dictionaryPath 是采集面指标字典（manage-agent#76）在本模块内的相对路径：
// plugins/kernel-monitor/collector → 仓库根 docs/metrics-help.csv。
const dictionaryPath = "../../../docs/metrics-help.csv"

// dictionaryHeader 是字典 CSV 的固定表头（列契约，manage-service metricMeta
// 按此消费）。改动表头必须同步所有消费方。
var dictionaryHeader = []string{
	"metric", "category", "type", "scope", "unit", "help", "description_zh",
	"source", "reference", "name_zh", "group_name", "group_ch_name",
}

// loadDictionary 读取字典 CSV，校验表头/必填列/无重复，并返回指定 group
// 下的指标名集合。
func loadDictionary(t *testing.T, group string) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.FromSlash(dictionaryPath))
	if err != nil {
		t.Fatalf("open dictionary %s: %v", dictionaryPath, err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse dictionary csv: %v", err)
	}
	if len(rows) == 0 {
		t.Fatalf("dictionary csv is empty")
	}
	for i, want := range dictionaryHeader {
		if i >= len(rows[0]) || rows[0][i] != want {
			t.Fatalf("dictionary header mismatch at col %d: got %q, want %q", i, rows[0][i], want)
		}
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[h] = i
	}
	set := map[string]bool{}
	for lineNo, row := range rows[1:] {
		if len(row) != len(dictionaryHeader) {
			t.Fatalf("line %d: got %d cols, want %d", lineNo+2, len(row), len(dictionaryHeader))
		}
		metric := row[idx["metric"]]
		if metric == "" {
			t.Fatalf("line %d: empty metric name", lineNo+2)
		}
		for _, col := range []string{"category", "type", "scope", "unit", "help", "description_zh", "name_zh", "group_name", "group_ch_name"} {
			if row[idx[col]] == "" {
				t.Errorf("metric %q: required column %q is empty", metric, col)
			}
		}
		if row[idx["group_name"]] != group {
			continue
		}
		if set[metric] {
			t.Errorf("duplicate dictionary row for metric %q", metric)
		}
		set[metric] = true
	}
	return set
}

// emittedNames 用夹具数据跑通 kernel-monitor 全部采集器的纯函数出口，
// 收集默认配置下会产出的指标名（= 默认白名单全集 + 自观测三件套）。
func emittedNames(t *testing.T) map[string]bool {
	t.Helper()
	got := map[string]bool{}
	add := func(metrics []*agent.Metric) {
		for _, m := range metrics {
			if m.Name == "" {
				t.Errorf("collector emitted metric with empty name")
			}
			got[m.Name] = true
		}
	}
	cfg := &config.AppConfig{}

	// vmstat：由默认白名单生成夹具（保证白名单字段全覆盖）
	vmLines := make([]string, 0, len(kernel.DefaultVmstatFields))
	for i, f := range kernel.DefaultVmstatFields {
		vmLines = append(vmLines, fmt.Sprintf("%s %d", f, i+1))
	}
	vmFields, err := kernel.ParseVmstat(strings.Join(vmLines, "\n"))
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	add(kernel.NewVmstatTask(cfg).ToMetrics(vmFields, 1))

	// buddyinfo：真实形态两行
	add(kernel.ParseBuddyinfo(
		"Node 0, zone      DMA      1      0      1      0      2      1      1      0      1      1      3\n"+
			"Node 0, zone   Normal   1024   2048   3072   4096   5120   6144   7168   8192   9216   10240   11264\n", 1))

	// memory_events：由默认白名单生成夹具
	evLines := make([]string, 0, len(kernel.DefaultMemoryEvents))
	for i, ev := range kernel.DefaultMemoryEvents {
		evLines = append(evLines, fmt.Sprintf("%s %d", ev, i))
	}
	add(kernel.NewMemoryEventsTask(cfg).ToMetrics(strings.Join(evLines, "\n"), 1))

	// sockstat：由默认白名单按 proto 分组成真实行形态
	byProto := map[string][]string{}
	for _, key := range net.DefaultSockstatFields {
		parts := strings.SplitN(key, ".", 2)
		byProto[parts[0]] = append(byProto[parts[0]], parts[1])
	}
	var ssLines []string
	for proto, fields := range byProto {
		toks := make([]string, 0, len(fields)*2)
		for i, f := range fields {
			toks = append(toks, f, fmt.Sprintf("%d", i+1))
		}
		ssLines = append(ssLines, strings.ToUpper(proto)+": "+strings.Join(toks, " "))
	}
	ssPairs, err := net.ParseSockstat(strings.Join(ssLines, "\n"))
	if err != nil {
		t.Fatalf("ParseSockstat: %v", err)
	}
	add(net.NewSockstatTask(cfg).ToMetrics(ssPairs, 1))

	// netstat：由默认白名单按段生成 表头行+数值行
	var nsLines []string
	for section, fields := range net.DefaultNetstatSections {
		nsLines = append(nsLines, section+": "+strings.Join(fields, " "))
		vals := make([]string, len(fields))
		for i := range vals {
			vals[i] = fmt.Sprintf("%d", i+1)
		}
		nsLines = append(nsLines, section+": "+strings.Join(vals, " "))
	}
	nsSections, err := net.ParseNetstat(strings.Join(nsLines, "\n"))
	if err != nil {
		t.Fatalf("ParseNetstat: %v", err)
	}
	add(net.NewNetstatTask(cfg).ToMetrics(nsSections, 1))

	// tcp_memory：水位四件套
	add(net.BuildTcpMemoryMetrics(58, 374220, 1))

	// io（#72）：临时目录夹具覆盖四个文件的全部导出字段
	ioRoot := t.TempDir()
	writeKV := func(name, content string) {
		if err := os.WriteFile(filepath.Join(ioRoot, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	statToks := make([]string, 0, len(io.StatFields))
	for i, f := range io.StatFields {
		statToks = append(statToks, fmt.Sprintf("%s=%d", f, i+1))
	}
	writeKV("io.stat", "8:0 "+strings.Join(statToks, " ")+"\n")
	maxToks := make([]string, 0, len(io.MaxFields))
	for i, f := range io.MaxFields {
		maxToks = append(maxToks, fmt.Sprintf("%s=%d", f, (i+1)*100))
	}
	writeKV("io.max", "8:0 "+strings.Join(maxToks, " ")+"\n")
	writeKV("io.cost.qos", "ctrl enable=1 target=50000000 grp=cost.model\n"+
		"rpct=0.000 rlat=70000 wpct=0.000 wlat=70000 min=10000 max=4000000\n")
	modelToks := make([]string, 0, len(io.ModelFields))
	for i, f := range io.ModelFields {
		modelToks = append(modelToks, fmt.Sprintf("%s=%d", f, (i+1)*10))
	}
	writeKV("io.cost.model", "ctrl none\n8:0 "+strings.Join(modelToks, " ")+"\n")
	ioTask := io.NewIOTask(cfg)
	ioTask.Root = ioRoot
	ioMetrics, err := ioTask.Collect(1)
	if err != nil {
		t.Fatalf("io Collect: %v", err)
	}
	add(ioMetrics)

	// 容器归属行（#82）：夹具 cgroup v2 树 + fixture proc 树显式开启
	// container_attribution.enabled（默认关采集器与字典行仍须同批维护）。
	containerCfg := &config.AppConfig{}
	containerCfg.ContainerAttribution.Enabled = true
	containerCfg.ContainerAttribution.TopK = 16
	containerCfg.ContainerAttribution.MaxGroups = 512
	containerCfg.ContainerAttribution.MaxDepth = 8
	containerCfg.Pressure.Enabled = true
	containerCfg.Pressure.Interval = 10
	baseDir := t.TempDir()
	procRoot := t.TempDir()
	writeC := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	writeC(filepath.Join(baseDir, "cgroup.controllers"), "cpu memory io pids\n")
	const podUID = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
	const containerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cdir := filepath.Join(baseDir, "kubepods.slice",
		"kubepods-burstable-pod"+podUID+".slice",
		"cri-containerd-"+containerID+".scope")
	cEvLines := make([]string, 0, len(kernel.DefaultMemoryEvents))
	for i, ev := range kernel.DefaultMemoryEvents {
		cEvLines = append(cEvLines, fmt.Sprintf("%s %d", ev, i+1))
	}
	writeC(filepath.Join(cdir, "memory.events"), strings.Join(cEvLines, "\n")+"\n")
	var statLines []string
	for i, m := range kernel.ContainerVmstatMappings {
		statLines = append(statLines, fmt.Sprintf("%s %d", m.StatKeys[0], (i+1)*1024))
	}
	writeC(filepath.Join(cdir, "memory.stat"), strings.Join(statLines, "\n")+"\n")
	writeC(filepath.Join(cdir, "cpu.pressure"), "some avg10=0.10 avg300=1.50 avg_total=1230000.00\n")
	writeC(filepath.Join(cdir, "memory.pressure"), "some avg10=0.00 avg300=2.25 avg_total=987654.00\nfull avg10=0.00 avg300=0.75 avg_total=111111.00\n")
	writeC(filepath.Join(cdir, "io.pressure"), "some avg10=3.40 avg300=0.20 avg_total=555555.00\nfull avg10=1.10 avg300=0.05 avg_total=22222.00\n")
	const pid = 4321
	writeC(filepath.Join(cdir, "cgroup.procs"), fmt.Sprintf("%d\n", pid))
	// 容器 netns fixture：覆盖全部默认白名单字段（netstat/sockstat/tcp_memory）。
	var cNsLines []string
	for section, fields := range net.DefaultNetstatSections {
		cNsLines = append(cNsLines, section+": "+strings.Join(fields, " "))
		vals := make([]string, len(fields))
		for i := range vals {
			vals[i] = fmt.Sprintf("%d", i+1)
		}
		cNsLines = append(cNsLines, section+": "+strings.Join(vals, " "))
	}
	writeC(filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net", "netstat"),
		strings.Join(cNsLines, "\n")+"\n")
	cByProto := map[string][]string{}
	for _, key := range net.DefaultSockstatFields {
		parts := strings.SplitN(key, ".", 2)
		cByProto[parts[0]] = append(cByProto[parts[0]], parts[1])
	}
	var cSsLines []string
	for proto, fields := range cByProto {
		toks := make([]string, 0, len(fields)*2)
		for i, f := range fields {
			toks = append(toks, f, fmt.Sprintf("%d", i+1))
		}
		cSsLines = append(cSsLines, strings.ToUpper(proto)+": "+strings.Join(toks, " "))
	}
	ssText := strings.Join(cSsLines, "\n") + "\n"
	writeC(filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net", "sockstat"), ssText)

	hostDir := t.TempDir()
	writeC(filepath.Join(hostDir, "vmstat"), strings.Join(vmLines, "\n")+"\n")
	writeC(filepath.Join(hostDir, "memory.events"), strings.Join(cEvLines, "\n")+"\n")
	writeC(filepath.Join(hostDir, "netstat"), strings.Join(cNsLines, "\n")+"\n")
	writeC(filepath.Join(hostDir, "sockstat"), ssText)
	writeC(filepath.Join(hostDir, "tcp_mem"), "100 200 300\n")

	metTask := kernel.NewMemoryEventsTask(containerCfg)
	metTask.EventsPath = filepath.Join(hostDir, "memory.events")
	metTask.ContainerBase = baseDir
	mv := func(ms []*agent.Metric, err error) {
		if err != nil {
			t.Fatalf("container fixture collect: %v", err)
		}
		add(ms)
	}
	mv(metTask.DoCollect(time.Unix(1700000000, 0)))

	vmTask := kernel.NewVmstatTask(containerCfg)
	vmTask.ProcPath = filepath.Join(hostDir, "vmstat")
	vmTask.ContainerBase = baseDir
	mv(vmTask.DoCollect(time.Unix(1700000000, 0)))

	nsTask := net.NewNetstatTask(containerCfg)
	nsTask.ProcPath = filepath.Join(hostDir, "netstat")
	nsTask.ContainerBase = baseDir
	nsTask.ProcRoot = procRoot
	mv(nsTask.DoCollect(time.Unix(1700000000, 0)))

	ssTask := net.NewSockstatTask(containerCfg)
	ssTask.ProcPath = filepath.Join(hostDir, "sockstat")
	ssTask.ContainerBase = baseDir
	ssTask.ProcRoot = procRoot
	mv(ssTask.DoCollect(time.Unix(1700000000, 0)))

	tcpTask := net.NewTcpMemoryTask(containerCfg)
	tcpTask.SockstatPath = filepath.Join(hostDir, "sockstat")
	tcpTask.TcpMemPath = filepath.Join(hostDir, "tcp_mem")
	tcpTask.ContainerBase = baseDir
	tcpTask.ProcRoot = procRoot
	mv(tcpTask.DoCollect(time.Unix(1700000000, 0)))

	psiContainerTask := kernel.NewPressureTask(containerCfg)
	psiContainerTask.PressureDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(psiContainerTask.PressureDir, "cpu"),
		[]byte("some avg10=0.10 avg300=1.50 avg_total=1230000.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(psiContainerTask.PressureDir, "memory"),
		[]byte("some avg10=0.00 avg300=2.25 avg_total=987654.00\nfull avg10=0.00 avg300=0.75 avg_total=111111.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(psiContainerTask.PressureDir, "io"),
		[]byte("some avg10=3.40 avg300=0.20 avg_total=555555.00\nfull avg10=1.10 avg300=0.05 avg_total=22222.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	psiContainerTask.ContainerBase = baseDir
	mv(psiContainerTask.DoCollect(time.Unix(1700000000, 0)))

	// 网络设备深度补面（#85）：conntrack/qdisc/netdev_hw/rdma_link 四个
	// 默认关 collector 的夹具全集（开关默认关，字典行仍须同批维护）。
	netExtCfg := &config.AppConfig{}
	netExtCfg.Net.Conntrack.Enabled = true
	netExtCfg.Net.Conntrack.Interval = 10
	netExtCfg.Net.Qdisc.Enabled = true
	netExtCfg.Net.Qdisc.Interval = 10
	netExtCfg.Net.HwDrop.Enabled = true
	netExtCfg.Net.HwDrop.Interval = 10
	netExtCfg.Net.RdmaLink.Enabled = true
	netExtCfg.Net.RdmaLink.Interval = 10

	conntrackDir := t.TempDir()
	writeC(filepath.Join(conntrackDir, "nf_conntrack_count"), "42\n")
	writeC(filepath.Join(conntrackDir, "nf_conntrack_max"), "65536\n")
	ctTask := net.NewConntrackTask(netExtCfg)
	ctTask.SysctlDir = conntrackDir
	mv(ctTask.DoCollect(time.Unix(1700000000, 0)))

	qTask := net.NewQdiscTask(netExtCfg)
	qTask.Read = func() ([]net.QdiscStats, error) {
		return []net.QdiscStats{{
			Netdev: "eth0", Kind: "fq_codel", Parent: ^uint32(0),
			Bytes: 1000, Packets: 20, Drops: 3, Requeues: 4,
			Overlimits: 5, QueueLength: 6, BacklogBytes: 7,
		}}, nil
	}
	mv(qTask.DoCollect(time.Unix(1700000000, 0)))

	hwDir := t.TempDir()
	hwEth := filepath.Join(hwDir, "eth0")
	writeC(filepath.Join(hwEth, "statistics", "rx_missed_errors"), "7\n")
	writeC(filepath.Join(hwEth, "statistics", "rx_dropped"), "11\n")
	writeC(filepath.Join(hwEth, "device", ".keep"), "")
	if err := os.Symlink("/sys/bus/pci/drivers/mlx5_core", filepath.Join(hwEth, "device", "driver")); err != nil {
		t.Fatalf("symlink driver: %v", err)
	}
	hwTask := net.NewHwDropTask(netExtCfg)
	hwTask.SysClassNet = hwDir
	mv(hwTask.DoCollect(time.Unix(1700000000, 0)))

	rdmaDir := t.TempDir()
	rdmaDev := filepath.Join(rdmaDir, "mlx5_0")
	writeC(filepath.Join(rdmaDev, "node_guid"), "0x248a070300abcd\n")
	writeC(filepath.Join(rdmaDev, "index"), "0\n")
	for i, counter := range net.RdmaLinkStandardCounters {
		writeC(filepath.Join(rdmaDev, "ports", "1", "counters", counter),
			fmt.Sprintf("%d\n", i+1))
	}
	rdmaTask := net.NewRdmaLinkTask(netExtCfg)
	rdmaTask.SysClassInfiniband = rdmaDir
	mv(rdmaTask.DoCollect(time.Unix(1700000000, 0)))

	// netdev_link（#92）：sysfs/class/net 夹具——eth0 物理网卡全量、bond0
	// 拓扑（slaves/active_slave/mode/mii_status）、veth0 虚拟网卡（speed=-1
	// 哨兵 + 缺文件 → speed/duplex/carrier 缺席）。开关默认关，字典行同批
	// 维护（与本文件其余默认关采集器同纪律）。
	netdevRoot := t.TempDir()
	writeC(filepath.Join(netdevRoot, "eth0", "speed"), "10000\n")
	writeC(filepath.Join(netdevRoot, "eth0", "duplex"), "full\n")
	writeC(filepath.Join(netdevRoot, "eth0", "operstate"), "up\n")
	writeC(filepath.Join(netdevRoot, "eth0", "carrier"), "1\n")
	writeC(filepath.Join(netdevRoot, "eth0", "carrier_changes"), "2\n")
	writeC(filepath.Join(netdevRoot, "eth0", "mtu"), "1500\n")
	writeC(filepath.Join(netdevRoot, "bond0", "operstate"), "up\n")
	writeC(filepath.Join(netdevRoot, "bond0", "carrier"), "1\n")
	writeC(filepath.Join(netdevRoot, "bond0", "mtu"), "1500\n")
	writeC(filepath.Join(netdevRoot, "bond0", "bonding", "slaves"), "eth0 eth1\n")
	writeC(filepath.Join(netdevRoot, "bond0", "bonding", "active_slave"), "eth0\n")
	writeC(filepath.Join(netdevRoot, "bond0", "bonding", "mode"), "active-backup 1\n")
	writeC(filepath.Join(netdevRoot, "bond0", "bonding", "mii_status"), "up\n")
	writeC(filepath.Join(netdevRoot, "veth0", "speed"), "-1\n")
	writeC(filepath.Join(netdevRoot, "veth0", "operstate"), "up\n")
	writeC(filepath.Join(netdevRoot, "veth0", "mtu"), "65535\n")
	netdevCfg := &config.AppConfig{}
	netdevCfg.Net.NetDevLink.Enabled = true
	netdevCfg.Net.NetDevLink.Interval = 10
	netdevTask := net.NewNetDevLinkTask(netdevCfg)
	netdevTask.SysNetDir = netdevRoot
	mv(netdevTask.DoCollect(time.Unix(1700000000, 0)))

	// pressure（#79）：夹具目录覆盖 some/full 全行。开关语义不改变字典
	// 覆盖判据——白名单全集在 enabled=true 时产出，夹具显式开启收集产出
	//（默认关的采集器，字典行与白名单仍须同批维护，与本采集器其余成员同纪律）。
	psiCfg := &config.AppConfig{}
	psiCfg.Pressure.Enabled = true
	psiCfg.Pressure.Interval = 10
	psiTask := kernel.NewPressureTask(psiCfg)
	psiTask.PressureDir = t.TempDir()
	psiWrite := func(name, content string) {
		if err := os.WriteFile(filepath.Join(psiTask.PressureDir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write psi fixture %s: %v", name, err)
		}
	}
	psiWrite("cpu", "some avg10=0.10 avg300=1.50 avg_total=1230000.00\n")
	psiWrite("memory", "some avg10=0.00 avg300=2.25 avg_total=987654.00\nfull avg10=0.00 avg300=0.75 avg_total=111111.00\n")
	psiWrite("io", "some avg10=3.40 avg300=0.20 avg_total=555555.00\nfull avg10=1.10 avg300=0.05 avg_total=22222.00\n")
	psiMetrics, err := psiTask.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("pressure DoCollect: %v", err)
	}
	add(psiMetrics)

	// timex（#87）：注入 adjtimex 状态覆盖全部导出字段。开关默认关，字典行
	// 仍须同批维护（与本文件其余默认关采集器同纪律）。
	timexCfg := &config.AppConfig{}
	timexCfg.Timex.Enabled = true
	timexCfg.Timex.Interval = 10
	timexTask := kernel.NewTimexTask(timexCfg)
	timexTask.Read = func() (kernel.TimexState, error) {
		return kernel.TimexState{
			Offset:   -12345,
			Freq:     65536 * 10, // 定点 ppm：65536×ppm → frequency_ppm=10
			Maxerror: 250000,
			Esterror: 5000,
			Status:   0x0001, // STA_PLL：无 STA_UNSYNC
			Tick:     10000,
			Jitter:   25,
		}, nil
	}
	mv(timexTask.DoCollect(time.Unix(1700000000, 0)))

	// cpufreq（#91）：sysfs 夹具目录（cpu0 全量 + cpu1 无 cpufreq 目录模拟
	// 离线跳过），覆盖 cur/max/governor 三类序列。
	cpufreqRoot := t.TempDir()
	writeC(filepath.Join(cpufreqRoot, "cpu0", "cpufreq", "scaling_cur_freq"), "2400000\n")
	writeC(filepath.Join(cpufreqRoot, "cpu0", "cpufreq", "scaling_max_freq"), "3600000\n")
	writeC(filepath.Join(cpufreqRoot, "cpu0", "cpufreq", "scaling_governor"), "performance\n")
	if err := os.MkdirAll(filepath.Join(cpufreqRoot, "cpu1"), 0o755); err != nil {
		t.Fatal(err)
	}
	cpufreqCfg := &config.AppConfig{}
	cpufreqCfg.Cpufreq.Enabled = true
	cpufreqCfg.Cpufreq.Interval = 10
	cpufreqTask := kernel.NewCpufreqTask(cpufreqCfg)
	cpufreqTask.SysCpuDir = cpufreqRoot
	mv(cpufreqTask.DoCollect(time.Unix(1700000000, 0)))

	// host_basics（#93）：sysctl 目录 + /proc/stat 夹具，覆盖全部 9 条序列。
	hbFsDir := t.TempDir()
	hbKernelDir := t.TempDir()
	hbStat := filepath.Join(t.TempDir(), "stat")
	writeC(filepath.Join(hbFsDir, "file-nr"), "19840\t0\t1048576\n")
	writeC(filepath.Join(hbFsDir, "file-max"), "1048576\n")
	writeC(filepath.Join(hbKernelDir, "random", "entropy_avail"), "3584\n")
	writeC(filepath.Join(hbKernelDir, "random", "poolsize"), "4096\n")
	writeC(filepath.Join(hbKernelDir, "tainted"), "4096\n")
	writeC(filepath.Join(hbKernelDir, "pid_max"), "4194304\n")
	writeC(hbStat, "cpu  100 0 200 3000 0 0 0 0 0 0\nintr 123456\nctxt 98765\nbtime 1600000000\nprocesses 67890\nprocs_running 3\nprocs_blocked 1\n")
	hbCfg := &config.AppConfig{}
	hbCfg.HostBasics.Enabled = true
	hbCfg.HostBasics.Interval = 10
	hbTask := kernel.NewHostBasicsTask(hbCfg)
	hbTask.SysFsDir = hbFsDir
	hbTask.SysKernelDir = hbKernelDir
	hbTask.ProcStatPath = hbStat
	mv(hbTask.DoCollect(time.Unix(1700000000, 0)))

	// numa（#94）：node0/meminfo 全白名单字段 + zoneinfo 全白名单字段
	//（单 zone Normal + 单 zone DMA32 缺 pages_free 模拟字段缺席）。
	numaRoot := t.TempDir()
	var numaMem strings.Builder
	for i, f := range kernel.DefaultNumaMeminfoFields {
		numaMem.WriteString(fmt.Sprintf("Node 0 %s:  %d kB\n", f, 1000+i))
	}
	writeC(filepath.Join(numaRoot, "node0", "meminfo"), numaMem.String())
	var numaZone strings.Builder
	numaZone.WriteString("Node 0, zone      Normal\n")
	for i, f := range kernel.DefaultZoneinfoFields {
		name := strings.ReplaceAll(f, "pages_free", "pages free")
		numaZone.WriteString(fmt.Sprintf("        %s  %d\n", name, 10+i))
	}
	numaZone.WriteString("        protection: (0 , 0 )\n")
	numaZoneinfo := filepath.Join(t.TempDir(), "zoneinfo")
	if err := os.WriteFile(numaZoneinfo, []byte(numaZone.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	numaCfg := &config.AppConfig{}
	numaCfg.Numa.Enabled = true
	numaCfg.Numa.Interval = 10
	numaTask := kernel.NewNumaTask(numaCfg)
	numaTask.SysNodeDir = numaRoot
	numaTask.ProcZoneinfoPath = numaZoneinfo
	mv(numaTask.DoCollect(time.Unix(1700000000, 0)))

	// softnet（#90）：15 列 softnet_stat 单 CPU 行 + 全向量 softirqs 单 CPU
	// 夹具（列映射 v6.6+ 口径；cpu 标签有界）。
	softnetDir := t.TempDir()
	var snRow strings.Builder
	for i := 0; i < 15; i++ {
		fmt.Fprintf(&snRow, "%08x ", i+1)
	}
	writeC(filepath.Join(softnetDir, "softnet_stat"), snRow.String()+"\n")
	var sqFile strings.Builder
	sqFile.WriteString("           CPU0\n")
	for vi, v := range net.DefaultSoftirqVectors {
		fmt.Fprintf(&sqFile, "%10s: %d\n", v, vi*10)
	}
	writeC(filepath.Join(softnetDir, "softirqs"), sqFile.String())
	softnetCfg := &config.AppConfig{}
	softnetCfg.Softnet.Enabled = true
	softnetCfg.Softnet.Interval = 10
	softnetTask := net.NewSoftnetTask(softnetCfg)
	softnetTask.SoftnetStatPath = filepath.Join(softnetDir, "softnet_stat")
	softnetTask.SoftirqsPath = filepath.Join(softnetDir, "softirqs")
	mv(softnetTask.DoCollect(time.Unix(1700000000, 0)))

	// delayacct（#86）：注入 Fetch 快照（基线轮 + 差分轮），宿主行 8 资源 +
	// 容器行 8 资源（复用上方容器归属夹具 baseDir 的 cgroup.procs pid=4321）。
	delayCfg := &config.AppConfig{}
	delayCfg.Delayacct.Enabled = true
	delayCfg.Delayacct.Interval = 15
	delayCfg.ContainerAttribution.Enabled = true
	delayCfg.ContainerAttribution.TopK = 16
	delayCfg.ContainerAttribution.MaxGroups = 512
	delayCfg.ContainerAttribution.MaxDepth = 8
	delayProbe := filepath.Join(t.TempDir(), "task_delayacct")
	if err := os.WriteFile(delayProbe, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	delayTask := kernel.NewDelayacctTask(delayCfg)
	delayTask.ProcDelayacctPath = delayProbe
	delayTask.ContainerBase = baseDir
	delayRound := 0
	delayTask.Fetch = func(maxTasks int) ([]kernel.TaskDelaySample, error) {
		delayRound++
		base := uint64(0)
		if delayRound > 1 {
			base = 1000 // 第二轮起产生差分增量
		}
		acc := kernel.TaskDelayAccum{
			CPU: base + 1, Blkio: base + 2, Swapin: base + 3, Freepages: base + 4,
			Thrashing: base + 5, Compact: base + 6, Wpcopy: base + 7, IRQ: base + 8,
		}
		return []kernel.TaskDelaySample{
			{Pid: pid, Accum: acc},  // pid=4321：容器夹具内的任务
			{Pid: 7777, Accum: acc}, // 宿主独有任务
		}, nil
	}
	mv(delayTask.DoCollect(time.Unix(1700000000, 0))) // 基线轮（无产出）
	mv(delayTask.DoCollect(time.Unix(1700000015, 0))) // 差分轮（宿主+容器行）

	// 采集器自观测三件套（#75，Manager.Collect 恒产出）
	got[MetricCollectorDuration] = true
	got[MetricCollectorSuccess] = true
	got[MetricCollectorError] = true

	return got
}

// TestDictionaryCoversEmittedMetrics 是 kernel-monitor 指标字典的漂移门
// （manage-agent#76/#70/#72）：
//
//   - 正向：夹具跑出的每个指标名必须在 docs/metrics-help.csv 有字典行；
//   - 反向：kernel_monitor 分组的每行字典必须能被默认配置产出
//     ——字典行必须对应真实默认输出，不许登记从未发射的名字。
//
// 夹具由各采集器的默认白名单生成：白名单扩缩与字典行必须同步改，否则即红。
func TestDictionaryCoversEmittedMetrics(t *testing.T) {
	dict := loadDictionary(t, "kernel_monitor")
	emitted := emittedNames(t)

	for name := range emitted {
		if !dict[name] {
			t.Errorf("emitted metric %q is missing from docs/metrics-help.csv (dictionary drift)", name)
		}
	}
	for name := range dict {
		if !emitted[name] {
			t.Errorf("dictionary row %q is never emitted by default config (stale row?)", name)
		}
	}
	if len(dict) == 0 {
		t.Fatalf("no kernel_monitor rows in dictionary")
	}
}
