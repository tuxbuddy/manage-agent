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

	// 采集器自观测三件套（#75，Manager.Collect 恒产出）
	got[MetricCollectorDuration] = true
	got[MetricCollectorSuccess] = true
	got[MetricCollectorError] = true

	return got
}

// TestDictionaryCoversEmittedMetrics 是 kernel-monitor 指标字典的漂移门
//（manage-agent#76/#70/#72）：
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
