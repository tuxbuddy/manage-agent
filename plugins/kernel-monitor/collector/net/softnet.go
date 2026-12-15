package net

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// softnet 列映射（/proc/net/softnet_stat，16 进制列）：
// 按 kernel net/core/net-procfs.c softnet_seq_show 固定映射并注明版本差异
// （#90 D2-A/D2-B）：
//
//	col 0 processed / col 1 dropped / col 2 time_squeeze——所有内核版本稳定；
//	col 8 cpu_collision——旧内核为真实碰撞计数；部分内核（≥v6.6）已弃用，
//	  内核固定写 0（内核原值照报，help 已注明）；
//	col 9 received_rps / col 10 flow_limit_count——≥11 列的内核；
//	col 12 cpu 序号（≥13 列的内核，softnet_get_online 跳过离线 CPU 后仍有
//	  该列可回真号）——缺失时退回行序号（热插拔机器可能与真号有出入）。
//	列数不足的行只报前 3 列；未识别列不猜测。
const (
	softnetColProcessed    = 0
	softnetColDropped      = 1
	softnetColTimeSqueeze  = 2
	softnetColCPUCollision = 8
	softnetColReceivedRPS  = 9
	softnetColFlowLimit    = 10
	softnetColCPUIndex     = 12
)

// DefaultSoftirqVectors 是 /proc/softirqs 的向量白名单（内核固定向量集，
// 有界枚举；新增向量显式扩表）。
var DefaultSoftirqVectors = []string{
	"HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL",
	"TASKLET", "SCHED", "HRTIMER", "RCU",
}

// softnetField 描述 softnet_stat 的一列导出（列号 + 最少列数 + 指标名）。
type softnetField struct {
	col     int
	minCols int
	metric  string
}

// softnetFields 是导出的六列（processed/dropped/time_squeeze/cpu_collision/
// received_rps/flow_limit_count）；cpu 标签取 col12（缺失退行序）。
var softnetFields = []softnetField{
	{softnetColProcessed, 3, "kernel_monitor.softnet.processed"},
	{softnetColDropped, 3, "kernel_monitor.softnet.dropped"},
	{softnetColTimeSqueeze, 3, "kernel_monitor.softnet.time_squeeze"},
	{softnetColCPUCollision, 9, "kernel_monitor.softnet.cpu_collision"},
	{softnetColReceivedRPS, 10, "kernel_monitor.softnet.received_rps"},
	{softnetColFlowLimit, 11, "kernel_monitor.softnet.flow_limit_count"},
}

// SoftnetTask 是网络软中断面采集任务（manage-agent#90）：
// /proc/net/softnet_stat 每 CPU 行 + /proc/softirqs 每向量每 CPU 计数。
//
// 开关：softnet.enabled 默认 false（未开启不注册任务、零读 proc 文件、零
// 序列）；开启后序列 = CPU 数 ×（6 softnet 列 + softirqs 向量数）——大核数
// 节点（96 核 ≈ 1500 条）基数明显，按节点角色（网关/负载均衡/高包量节点）开。
// 任一文件缺失 → 结构化 unsupported（两文件自 2.6 内核起同批存在）。
//
// 与 ebpf-sensor irq 探针互补：探针给「单次软中断耗时分布」，本 collector 给
// 「积压/丢弃/计数」——queue 丢包与 time_squeeze 是 NET_RX 处理不过来的直接证据。
type SoftnetTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// 两个数据源路径测试可覆写为夹具。
	SoftnetStatPath string // 默认 /proc/net/softnet_stat
	SoftirqsPath    string // 默认 /proc/softirqs
}

// NewSoftnetTask 创建 softnet 采集任务（调用方保证 enabled+interval）。
func NewSoftnetTask(cfg *config.AppConfig) *SoftnetTask {
	return &SoftnetTask{
		BaseTask: task.BaseTask{
			Name:     "softnet",
			Interval: cfg.Softnet.Interval,
		},
		cfg:             cfg,
		SoftnetStatPath: "/proc/net/softnet_stat",
		SoftirqsPath:    "/proc/softirqs",
	}
}

// DoCollect 读两个 proc 文件并产出指标。
func (t *SoftnetTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	statRaw, err := utils.ReadFile(t.SoftnetStatPath)
	if err != nil {
		return nil, fmt.Errorf("softnet unsupported: %s: %w", t.SoftnetStatPath, err)
	}
	softirqsRaw, err := utils.ReadFile(t.SoftirqsPath)
	if err != nil {
		return nil, fmt.Errorf("softnet unsupported: %s: %w", t.SoftirqsPath, err)
	}
	tsNs := uint64(ts.UnixNano())
	out := buildSoftnetMetrics(parseSoftnetStat(statRaw), tsNs)
	out = append(out, buildSoftirqsMetrics(parseSoftirqs(softirqsRaw), tsNs)...)
	return out, nil
}

// softnetSample 是 softnet_stat 一行的解析结果（CPU 标签 + 可用列）。
type softnetSample struct {
	cpu  string
	cols []uint64
}

// parseSoftnetStat 解析 /proc/net/softnet_stat：每 CPU 一行 16 进制列。
// 列数不符按内核口径处理：列数不足的行只报前 3 列（不猜未识别列）；
// 16 进制解析失败的列截断该行余列（宁可缺列不出错位序列）。
// 纯函数：夹具化单测与字典对账用。
func parseSoftnetStat(content string) []softnetSample {
	var out []softnetSample
	lineNo := 0
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var cols []uint64
		ok := true
		for _, f := range fields {
			v, err := strconv.ParseUint(f, 16, 64)
			if err != nil {
				ok = false
				break
			}
			cols = append(cols, v)
		}
		if !ok {
			continue
		}
		s := softnetSample{cpu: strconv.Itoa(lineNo), cols: cols}
		if len(cols) > softnetColCPUIndex {
			// ≥13 列内核：col12 是内核标注的 CPU 序号（比行序更准）。
			s.cpu = strconv.FormatUint(cols[softnetColCPUIndex], 10)
		}
		out = append(out, s)
		lineNo++
	}
	return out
}

// buildSoftnetMetrics 把 softnet 样本转成指标：列数足够才导出对应列
// （minCols 门槛），cpu 标签有界 = CPU 行数。
func buildSoftnetMetrics(samples []softnetSample, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, s := range samples {
		for _, f := range softnetFields {
			if len(s.cols) <= f.col || len(s.cols) < f.minCols {
				continue
			}
			val := float64(s.cols[f.col])
			out = append(out, &agent.Metric{
				Name: f.metric, NumValue: &val, TsNs: tsNs,
				Tags: map[string]string{"cpu": s.cpu},
			})
		}
	}
	return out
}

// softirqSample 是 /proc/softirqs 一向量一 CPU 的计数样本。
type softirqSample struct {
	Vector string
	CPU    string
	Value  uint64
}

// parseSoftirqs 解析 /proc/softirqs：表头行（CPU0 CPU1 …）给出 CPU 序号，
// 向量行 `NET_RX:   v0   v1 …` 给出每 CPU 累计计数；向量按白名单过滤
// （有界枚举）。纯函数：夹具化单测与字典对账用。
func parseSoftirqs(content string) []softirqSample {
	var out []softirqSample
	vectorSet := map[string]bool{}
	for _, v := range DefaultSoftirqVectors {
		vectorSet[v] = true
	}
	cpuLabels := []string{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if !strings.HasSuffix(fields[0], ":") {
			// 表头行（如 `      CPU0       CPU1`）：记下 CPU 标签序。
			cpuLabels = normalizeCPULabels(fields)
			continue
		}
		vector := strings.TrimSuffix(fields[0], ":")
		if !vectorSet[vector] {
			continue
		}
		for i, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				continue
			}
			cpu := strconv.Itoa(i)
			if i < len(cpuLabels) {
				cpu = cpuLabels[i]
			}
			out = append(out, softirqSample{Vector: vector, CPU: cpu, Value: v})
		}
	}
	return out
}

// normalizeCPULabels 把表头 CPU0/CPU1 归一化为数字标签（CPU\d+ → \d+）。
func normalizeCPULabels(fields []string) []string {
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if strings.HasPrefix(f, "CPU") {
			if n, err := strconv.Atoi(strings.TrimPrefix(f, "CPU")); err == nil && n >= 0 {
				out = append(out, strconv.Itoa(n))
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

// buildSoftirqsMetrics 把 softirqs 样本转成指标：单指标名 + vector/cpu 标签
// （vector 有界枚举、cpu 有界 = CPU 数）。
func buildSoftirqsMetrics(samples []softirqSample, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, s := range samples {
		val := float64(s.Value)
		out = append(out, &agent.Metric{
			Name: "kernel_monitor.softirqs.handled_total", NumValue: &val,
			TsNs: tsNs,
			Tags: map[string]string{"vector": s.Vector, "cpu": s.CPU},
		})
	}
	return out
}
