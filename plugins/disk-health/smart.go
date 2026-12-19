package main

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// SMARTData 是单设备 SMART 关键健康指标（issue #44 第 4 条）。
// 各字段 -1/空 表示该来源不提供该项（绝不拿 0 冒充「读到 0」）。
type SMARTData struct {
	// Source 标注数据来源：smartctl-ata / smartctl-nvme / nvme-cli。
	Source string
	// Reallocated / Pending / Uncorrectable 是 ATA 坏盘三要素。
	Reallocated   uint64
	Pending       uint64
	Uncorrectable uint64
	// MediaErrors / PercentageUsed / CriticalWarning 是 NVMe 健康项
	// （NVMe 无重分配扇区概念，用介质错误与寿命百分比）。
	MediaErrors     uint64
	PercentageUsed  int64 // -1 = 来源未提供
	CriticalWarning int64 // -1 = 来源未提供
}

// smartRunFn执行外部命令并返回组合输出（注入点，单测用假实现）。
type smartRunFn func(ctx context.Context, bin string, args ...string) ([]byte, error)

// realSmartRun 是默认实现：exec.CommandContext + 合并 stdout/stderr。
// smartctl 的退出码是位掩码（≠0 仍可能带完整数据），调用方以「能否解析出
// 已知属性」判定成败，而不是以退出码判定。
func realSmartRun(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	return out, err
}

// smartctlPowerModeSkip 判断 smartctl 退出码是否为「设备处于低功耗模式被
// -n standby 跳过」（manpage 位掩码 bit 6 = 64）。err 不是 *exec.ExitError
// （测试注入的假错误等）时返回 false，按原失败路径处理。
func smartctlPowerModeSkip(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ProcessState == nil {
		return false
	}
	return exitErr.ExitCode()&0x40 != 0
}

// smartCollector 按设备收集 SMART；smartctl 优先，NVMe 设备在 smartctl
// 缺失时回退 nvme-cli（issue #44 列举的两条工具链）。
type smartCollector struct {
	smartctl string // LookPath 结果；空 = 不可用
	nvme     string
	run      smartRunFn
}

// newSmartCollector 探测工具链（不存在是常态，不算错误）。
func newSmartCollector() *smartCollector {
	sc := &smartCollector{run: realSmartRun}
	if p, err := exec.LookPath("smartctl"); err == nil {
		sc.smartctl = p
	}
	if p, err := exec.LookPath("nvme"); err == nil {
		sc.nvme = p
	}
	return sc
}

// collect 取单设备 SMART；失败时 (nil, reason)。reason 结构化、可入
// degraded 标签，绝不吞错。
func (c *smartCollector) collect(ctx context.Context, dev string) (*SMARTData, string) {
	devPath := "/dev/" + dev
	var reasons []string

	if c.smartctl != "" {
		// -n standby（#122）：设备处于休眠时 smartctl 不做唤醒直接退出，
		// 每小时一次的采集不再唤醒做了 spindown 的盘（节电策略不被打破）。
		out, err := c.run(ctx, c.smartctl, "-n", "standby", "-A", devPath)
		if data, ok := parseSmartctl(string(out)); ok {
			return data, ""
		}
		// 退出码 bit 6（manpage 位掩码 = 64）：设备处于低功耗模式被跳过。
		// 按「跳过」而不是失败处理：返回空 reason，主流程不计入 degraded。
		// 注意 bit 1（=2，设备打开失败，如 USB 桥不识别）仍是失败，要如实上报。
		if smartctlPowerModeSkip(err) {
			return nil, ""
		}
		if err != nil {
			reasons = append(reasons, "smartctl: "+firstLine(err.Error()))
		}
		if s := smartctlFailReason(string(out)); s != "" {
			reasons = append(reasons, "smartctl: "+s)
		} else if len(out) > 0 {
			reasons = append(reasons, "smartctl: 输出无已知健康属性")
		}
	} else {
		reasons = append(reasons, "smartctl 不在 PATH")
	}

	// NVMe 设备回退 nvme-cli。
	if c.nvme != "" && strings.HasPrefix(dev, "nvme") {
		out, err := c.run(ctx, c.nvme, "smart-log", devPath)
		if data, ok := parseNvmeCli(string(out)); ok {
			return data, ""
		}
		if err != nil {
			reasons = append(reasons, "nvme-cli: "+firstLine(err.Error()))
		}
		if len(out) > 0 && !strings.Contains(string(out), "smart-log") {
			reasons = append(reasons, "nvme-cli: 输出无已知健康字段")
		}
	} else if c.nvme == "" {
		reasons = append(reasons, "nvme-cli 不在 PATH")
	}

	return nil, strings.Join(reasons, "; ")
}

// ---- 解析（纯函数，供单测） ----

// ataAttrRe 匹配 smartctl -A 的 ATA 属性行：
//
//	5 Reallocated_Sector_Ct 0x0033 100 100 010 Pre-fail Always - 0
var ataAttrRe = regexp.MustCompile(`^\s*(\d+)\s+([A-Za-z0-9_\-]+)\s+0x[0-9a-fA-F]+\s+\d+\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+(.*)$`)

// parseSmartctl 解析 smartctl -A 输出：先按 NVMe 形态，再按 ATA 属性表。
// 两者都认不出返回 ok=false（调用方据此判失败，绝不猜）。
func parseSmartctl(out string) (*SMARTData, bool) {
	if data, ok := parseSmartctlNVMe(out); ok {
		return data, true
	}
	return parseSmartctlATA(out)
}

// parseSmartctlATA 解析 ATA 属性表（SATA/SSD 经 SAT 桥接也走此形态）。
func parseSmartctlATA(out string) (*SMARTData, bool) {
	data := &SMARTData{Source: "smartctl-ata", PercentageUsed: -1, CriticalWarning: -1}
	found := false
	for _, line := range strings.Split(out, "\n") {
		m := ataAttrRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[2]
		raw := leadingUint(m[3])
		switch name {
		case "Reallocated_Sector_Ct":
			data.Reallocated = raw
			found = true
		case "Current_Pending_Sector":
			data.Pending = raw
			found = true
		case "Offline_Uncorrectable":
			data.Uncorrectable = raw
			found = true
		}
	}
	return data, found
}

// parseSmartctlNVMe 解析 smartctl 的 NVMe 段（Critical Warning /
// Percentage Used / Media and Data Integrity Errors）。
func parseSmartctlNVMe(out string) (*SMARTData, bool) {
	data := &SMARTData{Source: "smartctl-nvme", PercentageUsed: -1, CriticalWarning: -1}
	found := false
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := splitColonLine(line)
		if !ok {
			continue
		}
		switch key {
		case "Critical Warning":
			if v, err := strconv.ParseInt(strings.TrimPrefix(val, "0x"), 16, 64); err == nil {
				data.CriticalWarning = v
				found = true
			}
		case "Percentage Used":
			if v, ok := parsePercent(val); ok {
				data.PercentageUsed = v
				found = true
			}
		case "Media and Data Integrity Errors":
			if v, err := strconv.ParseUint(val, 10, 64); err == nil {
				data.MediaErrors = v
				found = true
			}
		}
	}
	return data, found
}

// parseNvmeCli 解析 `nvme smart-log` 输出（key : value 形态）。
func parseNvmeCli(out string) (*SMARTData, bool) {
	data := &SMARTData{Source: "nvme-cli", PercentageUsed: -1, CriticalWarning: -1}
	found := false
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "critical_warning":
			if v, err := strconv.ParseInt(strings.TrimPrefix(val, "0x"), 16, 64); err == nil {
				data.CriticalWarning = v
				found = true
			}
		case "percentage_used":
			if v, ok := parsePercent(val); ok {
				data.PercentageUsed = v
				found = true
			}
		case "media_errors":
			if v, err := strconv.ParseUint(val, 10, 64); err == nil {
				data.MediaErrors = v
				found = true
			}
		}
	}
	return data, found
}

// smartctlFailReason 从失败输出提取结构化原因（USB 桥接/RAID 后 SMART
// 不可达是 issue #44 的真实场景，必须如实上报）；命中多条全部保留。
func smartctlFailReason(out string) string {
	lower := strings.ToLower(out)
	var hits []string
	for _, pat := range []string{
		"unable to detect", "smart support is: unavailable",
		"permission denied", "no such file or directory",
		"unknown usb bridge", "does not support smart",
	} {
		if strings.Contains(lower, pat) {
			hits = append(hits, pat)
		}
	}
	return strings.Join(hits, ", ")
}

// leadingUint 取字符串开头的无符号整数（RAW 字段形如 "0"、"12 (…)"、
// "0 0 0"）；取不到返回 0。
func leadingUint(s string) uint64 {
	s = strings.TrimSpace(s)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0
	}
	v, _ := strconv.ParseUint(s[:i], 10, 64)
	return v
}

// parsePercent 解析 "3%" / "3" → 3。
func parsePercent(s string) (int64, bool) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// splitColonLine 拆 "Key : value" 行。
func splitColonLine(line string) (key, val string, ok bool) {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:]), true
}

// firstLine 取错误文本首行（结构化 reason 不带堆栈）。
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
