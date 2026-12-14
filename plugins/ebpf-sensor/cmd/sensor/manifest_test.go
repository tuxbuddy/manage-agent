package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/anomaly"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/blockio"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/fs"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/irq"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/offcpu"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/oom"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/reclaim"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/sched"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/tcp"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/vfs"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"gopkg.in/yaml.v3"
)

// diagnosisCapabilities 是控制面诊断模板引用的 required_capability 全集
// （manage-service docs/DIAGNOSIS.md）。清单里的能力名必须与之一致，
// 否则控制面下发任务时节点侧无法对上号。
var diagnosisCapabilities = map[string]string{
	"cpu_profile":  "ebpf.oncpu",
	"sched_offcpu": "ebpf.offcpu",
	"blockio_slow": "ebpf.blockio",
	"net_path":     "ebpf.net",
}

// probeCap 是清单 capabilities.probes 单条声明（运行时 sdk.Capabilities
// 只有单个 name，探针级矩阵是清单扩展字段，见 #64）。
type probeCap struct {
	Probe            string   `yaml:"probe"`
	Capability       string   `yaml:"capability"`
	Mode             string   `yaml:"mode"`
	ReadOnly         bool     `yaml:"read_only"`
	SideEffects      []string `yaml:"side_effects"`
	RiskLevel        string   `yaml:"risk_level"`
	ApprovalRequired bool     `yaml:"approval_required"`
	MapKib1CPU       int      `yaml:"map_kib_1cpu"`
}

// manifestDoc 是清单里 sdk.Capabilities 之外的扩展字段（probes / budget）。
type manifestDoc struct {
	SDKVersion   int `yaml:"sdk_version"`
	Capabilities struct {
		Probes []probeCap `yaml:"probes"`
		Budget struct {
			MapBytes         int64 `yaml:"map_bytes"`
			RSSPeakMiB       int   `yaml:"rss_peak_mib"`
			CPUSteadyPercent int   `yaml:"cpu_steady_percent"`
		} `yaml:"budget"`
	} `yaml:"capabilities"`
}

func readManifest(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "ebpf_sensor.yml"))
	if err != nil {
		t.Fatalf("读取 ebpf_sensor.yml: %v", err)
	}
	return raw
}

// nopEmitter 满足 probes.Emitter：探针构造与 SpecForBudget 都不需要真正发射。
type nopEmitter struct{}

func (nopEmitter) EmitEvent(string, float64, bpfevent.EventOptions) error { return nil }
func (nopEmitter) EmitHistogramBatch(string, []byte, bpfevent.EventOptions, map[string]any) error {
	return nil
}
func (nopEmitter) EmitEventArtifactBatch(string, float64, bpfevent.EventOptions, string, map[string]any) error {
	return nil
}
func (nopEmitter) EmitSensorRecord(string, map[string]any) error { return nil }

// budgetProviders 把清单 probe 名映射到实现 BudgetSpecProvider 的探针构造
// （profile_oncpu 走 perf_event 直挂，不加载 BPF，故不在表内）。
func budgetProviders() map[string]probes.BudgetSpecProvider {
	return map[string]probes.BudgetSpecProvider{
		"sched_runqlat":   sched.New(nopEmitter{}, 15*time.Second, "test"),
		"blockio_latency": blockio.New(nopEmitter{}, 15*time.Second, 100*time.Millisecond, "test"),
		"tcp_retrans":     tcp.New(nopEmitter{}, 15*time.Second, "test"),
		"oom_events":      oom.New(nopEmitter{}, 15*time.Second, "test"),
		"reclaim_skbdrop": reclaim.New(nopEmitter{}, 15*time.Second, "test"),
		"vfs_pagefault":   vfs.New(nopEmitter{}, 15*time.Second, 100*time.Millisecond, "test"),
		"irq_wakeup":      irq.New(nopEmitter{}, 15*time.Second, "test"),
		"offcpu":          offcpu.New(nopEmitter{}, 15*time.Second, 10*time.Millisecond, "test"),
		"fs_ext4":         fs.New(nopEmitter{}, 15*time.Second, "test"),
		"kernel_anomaly":  anomaly.New(nopEmitter{}, 15*time.Second, "test"),
	}
}

// TestManifestRuntimeParse 用真实运行时解析路径（internal/plugin 的
// yaml 解码）对账 sdk_version 与 capabilities 主块：清单能被插件管理器
// 加载、risk_level 合法、能力身份齐全，才会进插件清单（inventory）上报。
func TestManifestRuntimeParse(t *testing.T) {
	var p plugin.Plugin
	if err := yaml.Unmarshal(readManifest(t), &p); err != nil {
		t.Fatalf("清单解码失败（运行时同样会拒绝）: %v", err)
	}
	if p.Name != "ebpf_sensor" {
		t.Errorf("name = %q, want ebpf_sensor", p.Name)
	}
	if p.SDKVersion != sdk.SDKVersion {
		t.Errorf("sdk_version = %d, want %d（与 plugins/sdk 契约一致）", p.SDKVersion, sdk.SDKVersion)
	}
	if !sdk.IsSDKVersionSupported(p.SDKVersion) {
		t.Fatalf("sdk_version %d 不在 agent 支持范围内，加载会被拒绝", p.SDKVersion)
	}
	c := p.Capabilities
	if c == nil {
		t.Fatal("capabilities 块缺失：控制面将看不到本插件的能力声明")
	}
	if c.Name == "" || c.Version == "" || c.Provider == "" {
		t.Errorf("能力身份不完整: %+v", c)
	}
	if !sdk.IsValidRiskLevel(c.RiskLevel) || c.RiskLevel == "" {
		t.Errorf("risk_level = %q, want low/medium/high 之一", c.RiskLevel)
	}
	if !c.ReadOnly {
		t.Error("ebpf-sensor 是纯采集插件，read_only 应为 true")
	}
	if !c.ApprovalRequired {
		t.Error("诊断探针挂载受控制面审批 + 节点本地策略把关，approval_required 应为 true")
	}
	if c.Requirements.OS != "linux" {
		t.Errorf("requirements.os = %q, want linux", c.Requirements.OS)
	}
	if len(c.Requirements.Privileges) == 0 {
		t.Error("requirements.privileges 不能为空（加载 BPF 的特权前置条件）")
	}
	if len(c.Requirements.KernelFeatures) == 0 {
		t.Error("requirements.kernel_features 不能为空（宿主据此做能力探测）")
	}
	if !c.Supports.DryRun || !c.Supports.Idempotency || !c.Supports.Verification {
		t.Errorf("supports 声明不完整: %+v", c.Supports)
	}
}

// TestManifestProbesCoverRegistry 清单探针矩阵必须覆盖探针注册表全部条目
// （单一真相源 = features.DefaultRequirements），且不残留已移除的探针。
func TestManifestProbesCoverRegistry(t *testing.T) {
	doc := parseDoc(t)
	got := map[string]probeCap{}
	for _, pc := range doc.Capabilities.Probes {
		if _, dup := got[pc.Probe]; dup {
			t.Fatalf("探针 %q 在清单中重复声明", pc.Probe)
		}
		got[pc.Probe] = pc
	}

	var want []string
	for _, r := range features.DefaultRequirements() {
		want = append(want, r.Name)
	}
	sort.Strings(want)
	for _, name := range want {
		if _, ok := got[name]; !ok {
			t.Errorf("注册表探针 %q 未在清单 capabilities.probes 中声明", name)
		}
	}
	for name := range got {
		found := false
		for _, w := range want {
			if w == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("清单探针 %q 不在注册表中（探针已移除？请同步清单）", name)
		}
	}
	if len(doc.Capabilities.Probes) != len(want) {
		t.Fatalf("清单探针数 = %d, 注册表 = %d", len(doc.Capabilities.Probes), len(want))
	}
}

// TestManifestDiagnosisCapabilityNames 诊断能力名必须与控制面
// required_capability 契约逐字一致（供控制面引用）。
func TestManifestDiagnosisCapabilityNames(t *testing.T) {
	doc := parseDoc(t)
	byProbe := map[string]probeCap{}
	for _, pc := range doc.Capabilities.Probes {
		byProbe[pc.Probe] = pc
	}
	probeOfCapability := map[string]string{
		"ebpf.oncpu":   "profile_oncpu",
		"ebpf.offcpu":  "offcpu",
		"ebpf.blockio": "blockio_latency",
		"ebpf.net":     "tcp_retrans",
	}
	for tpl, capName := range diagnosisCapabilities {
		wantProbe := probeOfCapability[capName]
		pc, ok := byProbe[wantProbe]
		if !ok {
			t.Errorf("诊断模板 %s 依赖的探针 %q 未在清单声明", tpl, wantProbe)
			continue
		}
		if pc.Capability != capName {
			t.Errorf("探针 %q 的 capability = %q, 契约要求 %q（模板 %s）", wantProbe, pc.Capability, capName, tpl)
		}
		if !pc.ApprovalRequired {
			t.Errorf("诊断能力 %q 需要审批（模板 %s），approval_required 应为 true", capName, tpl)
		}
		if pc.Mode != "diagnosis" && pc.Mode != "both" {
			t.Errorf("探针 %q mode = %q, want diagnosis|both", wantProbe, pc.Mode)
		}
	}
}

// TestManifestProbeFields 逐探针的只读/副作用/风险级/审批声明必须自洽。
func TestManifestProbeFields(t *testing.T) {
	doc := parseDoc(t)
	validRisk := map[string]bool{"low": true, "medium": true, "high": true}
	validMode := map[string]bool{"resident": true, "diagnosis": true, "both": true}
	for _, pc := range doc.Capabilities.Probes {
		if !pc.ReadOnly {
			t.Errorf("探针 %q: 全部探针均为只读采集，read_only 应为 true", pc.Probe)
		}
		if !validMode[pc.Mode] {
			t.Errorf("探针 %q: mode = %q, want resident|diagnosis|both", pc.Probe, pc.Mode)
		}
		if !validRisk[pc.RiskLevel] {
			t.Errorf("探针 %q: risk_level = %q, want low|medium|high", pc.Probe, pc.RiskLevel)
		}
		if len(pc.SideEffects) == 0 {
			t.Errorf("探针 %q: side_effects 不能为空（有副作用才需显式标记）", pc.Probe)
		}
		if pc.Mode == "diagnosis" && !pc.ApprovalRequired {
			t.Errorf("探针 %q: 按需诊断探针必须 approval_required: true", pc.Probe)
		}
		if !strings.HasPrefix(pc.Capability, "ebpf.") {
			t.Errorf("探针 %q: capability %q 不在 ebpf.* 命名空间", pc.Probe, pc.Capability)
		}
	}
	// 能力名不重复（一个能力只能对应一条声明）。
	seen := map[string]string{}
	for _, pc := range doc.Capabilities.Probes {
		if prev, dup := seen[pc.Capability]; dup {
			t.Errorf("capability %q 被 %q 与 %q 重复声明", pc.Capability, prev, pc.Probe)
		}
		seen[pc.Capability] = pc.Probe
	}
	// 插件级 risk_level 必须覆盖全部探针风险级（取上界）。
	order := map[string]int{"low": 1, "medium": 2, "high": 3}
	var p plugin.Plugin
	if err := yaml.Unmarshal(readManifest(t), &p); err != nil {
		t.Fatal(err)
	}
	maxProbe := 0
	for _, pc := range doc.Capabilities.Probes {
		if order[pc.RiskLevel] > maxProbe {
			maxProbe = order[pc.RiskLevel]
		}
	}
	if order[p.Capabilities.RiskLevel] < maxProbe {
		t.Errorf("插件级 risk_level=%q 低于探针上界（清单取上界语义）", p.Capabilities.RiskLevel)
	}
}

// TestManifestBudget 资源开销预算：sensor 级门槛齐全；每条 BPF 探针的
// map_kib_1cpu 是 1 CPU 实测基线（上界），超出即报错——防 BPF map 无声膨胀。
func TestManifestBudget(t *testing.T) {
	doc := parseDoc(t)
	b := doc.Capabilities.Budget
	if b.MapBytes <= 0 || b.RSSPeakMiB <= 0 || b.CPUSteadyPercent <= 0 {
		t.Fatalf("budget 块不完整: %+v", b)
	}
	if b.MapBytes != budget.DefaultBytes {
		t.Errorf("budget.map_bytes = %d, want 默认值 %d（-map-budget）", b.MapBytes, budget.DefaultBytes)
	}

	providers := budgetProviders()
	for _, pc := range doc.Capabilities.Probes {
		p, ok := providers[pc.Probe]
		if !ok {
			if pc.MapKib1CPU != 0 {
				t.Errorf("探针 %q 无 BPF map，map_kib_1cpu 应为 0（或省略）", pc.Probe)
			}
			continue
		}
		spec, err := p.SpecForBudget()
		if err != nil {
			t.Errorf("%s: 取 CollectionSpec 失败: %v", pc.Probe, err)
			continue
		}
		est := budget.EstimateSpec(spec, 1)
		if pc.MapKib1CPU <= 0 {
			t.Errorf("探针 %q 缺少 map_kib_1cpu 声明（1 CPU 基线 %d 字节）", pc.Probe, est)
			continue
		}
		if est > int64(pc.MapKib1CPU)*1024 {
			t.Errorf("探针 %q: 1 CPU map 估算 %d 字节 超出声明上限 %d 字节（map_kib_1cpu=%d）——BPF map 有增长，请同步清单",
				pc.Probe, est, int64(pc.MapKib1CPU)*1024, pc.MapKib1CPU)
		}
	}
}

func parseDoc(t *testing.T) manifestDoc {
	t.Helper()
	var doc manifestDoc
	if err := yaml.Unmarshal(readManifest(t), &doc); err != nil {
		t.Fatalf("清单扩展字段解码失败: %v", err)
	}
	return doc
}
