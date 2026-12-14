// Package readmecheck 渲染并校验 plugins/ebpf-sensor/README.md 的机器可读
// 进度块（```progress-json 围栏）——manage-agent#50。
//
// 单一真相源是探针注册表（internal/features：DefaultRequirements 的探针清单
// 与内核需求、SharedFeatureChecks 的共享特性位）；README 的能力进度由本包
// 从注册表渲染并与 README 实际内容对账，CI（plugins 矩阵 go test）判漂移即红。
//
// 对账三层：
//  1. progress-json 块 == Render(注册表)（-update 可重写 README）；
//  2. 进度勾选：注册表探针的 issue 必须在 README 进度列表标 [x]，平台项
//     （#7/#8/#9/#14/#15/#16/#20 等不在注册表的条目）的勾选状态必须与
//     实现证据文件存在性一致——文件在 = 已落地，README 不得标 [ ]；
//  3. 能力探测项表必须覆盖注册表用到的全部检查项（含 fentry/tracefs）。
package readmecheck

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
)

// Schema 是进度块的格式版本；渲染格式变化时递增。
const Schema = "ebpf-sensor-progress/v1"

// READMERelPath 是被对账的 README 相对仓根的路径。
const READMERelPath = "plugins/ebpf-sensor/README.md"

// Fence 是进度块的围栏语言标记。
const Fence = "progress-json"

// ProbeIssue 把注册表探针名映射到 README 进度条目的 issue 号。
// 这是文档元数据（注册表本身只关心内核需求）：注册表新增探针时必须在此
// 登记并在 README 进度列表补对应 [x] 行，否则本包测试红。
var ProbeIssue = map[string]int{
	"sched_runqlat":   10,
	"blockio_latency": 11,
	"tcp_retrans":     12,
	"oom_events":      13,
	"reclaim_skbdrop": 22,
	"vfs_pagefault":   21,
	"irq_wakeup":      23,
	"offcpu":          16,
	"profile_oncpu":   16, // 与 offcpu 同属 #16 进度条目
	"fs_ext4":         44,
	"kernel_anomaly":  73,
}

// PlatformItem 是 README 进度列表中不在探针注册表里的平台能力项。
// Status 不手写：由 Evidence 指向的实现文件是否存在推导（存在 = done），
// README 勾选必须与推导结果一致——这就是「生命周期/遥测管道进度」的对账。
type PlatformItem struct {
	Issue int
	Title string
	// Evidence 是相对仓根的实现证据文件路径（存在即视为已落地）。
	Evidence string
}

// PlatformItems 是平台能力项清单（README 进度列表里非探针的条目）。
// 新增平台级进度项时在此登记证据文件，避免进度标注再次漂移。
var PlatformItems = []PlatformItem{
	{Issue: 7, Title: "常驻 Daemon 插件生命周期", Evidence: "internal/plugin/daemon.go"},
	{Issue: 8, Title: "遥测管道分级与批量上报", Evidence: "internal/httpreport/telemetry.go"},
	{Issue: 9, Title: "内核能力探测（Capability Detector）", Evidence: "plugins/ebpf-sensor/internal/features/detector.go"},
	{Issue: 14, Title: "BPF 资源预算 / TTL / 资源隔离", Evidence: "plugins/ebpf-sensor/internal/budget/budget.go"},
	{Issue: 15, Title: "容器 / CRI / K8s 元数据富化", Evidence: "plugins/ebpf-sensor/internal/cri/resolver.go"},
	{Issue: 16, Title: "On-CPU 火焰图 / Off-CPU", Evidence: "plugins/ebpf-sensor/internal/probes/profile/profile.go"},
	{Issue: 20, Title: "共享特性位对齐与宿主侧探针租约", Evidence: "plugins/ebpf-sensor/internal/lease/lease.go"},
}

// CapabilityCheckOrder 是 README「能力探测项」表应覆盖的检查项顺序
// （与 Detector/Prober 实际产出的 Check 名一致）。
var CapabilityCheckOrder = []string{
	features.CheckBTF,
	features.CheckBPFSyscall,
	features.CheckRingbuf,
	features.CheckPerfbuf,
	features.CheckTracepoint,
	features.CheckKprobe,
	features.CheckFentry,
	features.CheckTracefs,
}

// ProbeEntry 是进度块中的一个探针条目。
type ProbeEntry struct {
	Name       string   `json:"name"`
	Issue      int      `json:"issue"`
	NeedsBTF   bool     `json:"needs_btf"`
	NeedsProg  string   `json:"needs_prog,omitempty"`
	Transports []string `json:"transports"`
	// PerfEventOnly 标注 perf_event 直挂探针（不加载 BPF 程序、
	// 不依赖 bpf() 能力位），与注册表字段同义。
	PerfEventOnly bool `json:"perf_event_only,omitempty"`
}

// PlatformEntry 是进度块中的一个平台能力项（Status 见 PlatformItem）。
type PlatformEntry struct {
	Issue    int    `json:"issue"`
	Title    string `json:"title"`
	Status   string `json:"status"` // "done" | "pending"
	Evidence string `json:"evidence"`
}

// Progress 是进度块的完整 JSON 形态（对账基准）。
type Progress struct {
	Schema           string          `json:"schema"`
	Probes           []ProbeEntry    `json:"probes"`
	SharedFeatures   []string        `json:"shared_features"`
	CapabilityChecks []string        `json:"capability_checks"`
	Platform         []PlatformEntry `json:"platform"`
}

// FindRepoRoot 从 start 目录向上寻找 manage-agent 仓根
// （含 module github.com/tuxbuddy/manage-agent 的 go.mod）。
func FindRepoRoot(start string) (string, error) {
	dir := start
	for i := 0; i < 16; i++ {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.HasPrefix(string(b), "module github.com/tuxbuddy/manage-agent\n") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("readmecheck: 从 %s 未找到 manage-agent 仓根 go.mod", start)
}

// Render 从探针注册表与平台证据文件生成期望的进度块 JSON（确定性输出：
// 注册表顺序 + PlatformItems 顺序 + 检查项固定顺序，无时间戳）。
func Render(repoRoot string) ([]byte, error) {
	reqs := features.DefaultRequirements()
	probes := make([]ProbeEntry, 0, len(reqs))
	for _, r := range reqs {
		issue, ok := ProbeIssue[r.Name]
		if !ok {
			return nil, fmt.Errorf("readmecheck: 注册表探针 %q 未登记 ProbeIssue 映射（新增探针需补 issue 号与 README 进度行）", r.Name)
		}
		tr := make([]string, 0, len(r.Transports))
		for _, t := range r.Transports {
			tr = append(tr, string(t))
		}
		probes = append(probes, ProbeEntry{
			Name:          r.Name,
			Issue:         issue,
			NeedsBTF:      r.NeedsBTF,
			NeedsProg:     r.NeedsProg,
			Transports:    tr,
			PerfEventOnly: r.PerfEventOnly,
		})
	}
	// 反向校验：映射表不得残留已从注册表移除的探针。
	alive := map[string]bool{}
	for _, r := range reqs {
		alive[r.Name] = true
	}
	var stale []string
	for name := range ProbeIssue {
		if !alive[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		return nil, fmt.Errorf("readmecheck: ProbeIssue 残留已移除的探针: %v", stale)
	}

	featuresOut := make([]string, 0, 8)
	for _, pair := range features.SharedFeatureChecks() {
		featuresOut = append(featuresOut, pair[0])
	}

	platform := make([]PlatformEntry, 0, len(PlatformItems))
	for _, it := range PlatformItems {
		status := "pending"
		if info, err := os.Stat(filepath.Join(repoRoot, it.Evidence)); err == nil && !info.IsDir() {
			status = "done"
		}
		platform = append(platform, PlatformEntry{
			Issue:    it.Issue,
			Title:    it.Title,
			Status:   status,
			Evidence: it.Evidence,
		})
	}

	doc := Progress{
		Schema:           Schema,
		Probes:           probes,
		SharedFeatures:   featuresOut,
		CapabilityChecks: append([]string(nil), CapabilityCheckOrder...),
		Platform:         platform,
	}
	buf, err := json.MarshalIndent(&doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(buf, '\n'), nil
}

// ExtractBlock 从 README 内容中取出 ```progress-json 围栏内的 JSON 文本。
func ExtractBlock(readme []byte) ([]byte, bool) {
	open := "```" + Fence + "\n"
	s := string(readme)
	i := strings.Index(s, open)
	if i < 0 {
		return nil, false
	}
	rest := s[i+len(open):]
	j := strings.Index(rest, "\n```")
	if j < 0 {
		return nil, false
	}
	return []byte(rest[:j+1]), true
}

// ReplaceBlock 用新块替换 README 中已有的进度块；块不存在时插到
// 「## 当前进度」标题之后。
func ReplaceBlock(readme, block []byte) ([]byte, error) {
	open := "```" + Fence + "\n"
	s := string(readme)
	i := strings.Index(s, open)
	if i >= 0 {
		rest := s[i+len(open):]
		j := strings.Index(rest, "\n```")
		if j < 0 {
			return nil, fmt.Errorf("readmecheck: progress-json 围栏未闭合")
		}
		end := i + len(open) + j + len("\n```")
		// 保留闭合围栏：block 自带尾换行，补回 "```" 再接原有后续内容。
		return []byte(s[:i] + open + string(block) + "```" + s[end:]), nil
	}
	// 插入：定位「## 当前进度」标题行末尾。
	m := regexp.MustCompile(`(?m)^## 当前进度[^\n]*\n`).FindStringIndex(s)
	if m == nil {
		return nil, fmt.Errorf("readmecheck: README 缺少 progress-json 块且找不到「## 当前进度」标题，无法自动插入")
	}
	insert := "\n机器可读进度块（单一真相源 = 探针注册表，`scripts/reconcile-readme.sh` 渲染，CI 对账判漂移）：\n\n```" +
		Fence + "\n" + string(block) + "```\n"
	return []byte(s[:m[1]] + insert + s[m[1]:]), nil
}
