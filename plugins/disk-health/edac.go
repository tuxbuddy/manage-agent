package main

// EDAC 内存纠错采集源（issue #57，Epic#13 第 4 源）：读
// /sys/devices/system/edac/mc*/ 的 ce_count / ue_count 与 dimm 标签
// （mc*/dimm*/label），产出结构化计数。
//
// 边界（不伪造能力）：EDAC 是内核 CONFIG_EDAC 的 sysfs 面，服务器与开启
// EDAC 的机器才有；VM 与多数桌面没有——源缺失时 Available=false + 结构化
// 原因，指标面显式 unavailable（绝不发 0 计数冒充「读到 0 个错」）。
//
// 有界性：控制器 ≤ maxEDACMCs、单控制器 dimm ≤ maxEDACDimms，标签值经
// truncTag 截断（防单帧膨胀）。

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// maxEDACMCs 是单次采集的内存控制器上限（/sys EDAC 现实为 1~8 个）。
	maxEDACMCs = 8
	// maxEDACDimms 是单控制器 dimm 上限（每通道 2 条 × 4 通道再留量）。
	maxEDACDimms = 16
)

// EDACDimm 是单条内存的标签与（驱动提供时的）逐条计数。
type EDACDimm struct {
	Label string
	CE    uint64
	UE    uint64
	// HasCount 表示驱动暴露了 dimm 级 ce_count/ue_count（多数驱动只有
	// mc 级计数；没有时不发逐条计数，绝不拿 mc 级数值冒充逐条读数）。
	HasCount bool
}

// EDACMC 是单内存控制器（mc）的纠错计数。
type EDACMC struct {
	ID    string // "mc0"
	CE    uint64 // Corrected Error 累计
	UE    uint64 // Uncorrected Error 累计
	Dimms []EDACDimm
}

// EDACResult 是一轮 EDAC 采集结论。
type EDACResult struct {
	Available bool
	Reason    string // 不可用原因（Available=false 时非空）
	Note      string // 部分控制器不可读等附注（Available=true 时可非空）
	MCs       []EDACMC
}

var (
	mcDirRe   = regexp.MustCompile(`^mc\d+$`)
	dimmDirRe = regexp.MustCompile(`^dimm\d+$`)
)

// collectEDAC 读取 EDAC sysfs 树（root 形如 /sys/devices/system/edac）。
// 纯读取 + 解析，单测用 fixture 树覆盖（含缺失/空树/坏计数路径）。
func collectEDAC(root string) EDACResult {
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return EDACResult{Reason: "EDAC sysfs 不存在: " + root +
				"（内核未启用 CONFIG_EDAC 或无 EDAC 驱动，VM/桌面常见）"}
		}
		return EDACResult{Reason: "读取 EDAC sysfs 失败: " + firstLine(err.Error())}
	}
	var res EDACResult
	var failures []string
	for _, e := range entries {
		if !e.IsDir() || !mcDirRe.MatchString(e.Name()) {
			continue
		}
		if len(res.MCs) >= maxEDACMCs {
			break
		}
		mc, err := readEDACMC(filepath.Join(root, e.Name()), e.Name())
		if err != nil {
			failures = append(failures, e.Name()+": "+firstLine(err.Error()))
			continue
		}
		res.MCs = append(res.MCs, mc)
	}
	switch {
	case len(res.MCs) > 0:
		res.Available = true
		if len(failures) > 0 {
			res.Note = "部分 EDAC 控制器计数不可读: " + strings.Join(failures, "; ")
		}
	case len(failures) > 0:
		res.Reason = "EDAC 控制器计数不可读: " + strings.Join(failures, "; ")
	default:
		res.Reason = "EDAC sysfs 下无 mc* 控制器（内核未启用 EDAC 或驱动未绑定）"
	}
	return res
}

// readEDACMC 读单个 mc 目录的计数与 dimm 列表；计数不可读返回错误
// （调用方如实记入失败，绝不猜 0）。
func readEDACMC(dir, id string) (EDACMC, error) {
	ce, err := readUintFile(filepath.Join(dir, "ce_count"))
	if err != nil {
		return EDACMC{}, err
	}
	ue, err := readUintFile(filepath.Join(dir, "ue_count"))
	if err != nil {
		return EDACMC{}, err
	}
	return EDACMC{ID: id, CE: ce, UE: ue, Dimms: readEDACDimms(dir)}, nil
}

// readEDACDimms 枚举 dimm* 子目录：label 缺省用目录名；dimm 级计数文件
// 成对存在才置 HasCount（枚举失败返回 nil——mc 计数已读到，标签只是增益）。
func readEDACDimms(dir string) []EDACDimm {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []EDACDimm
	for _, e := range entries {
		if !e.IsDir() || !dimmDirRe.MatchString(e.Name()) {
			continue
		}
		if len(out) >= maxEDACDimms {
			break
		}
		dimmDir := filepath.Join(dir, e.Name())
		label := e.Name()
		if raw, err := os.ReadFile(filepath.Join(dimmDir, "label")); err == nil {
			if s := strings.TrimSpace(string(raw)); s != "" {
				label = truncTag(s)
			}
		}
		d := EDACDimm{Label: label}
		if ce, err := readUintFile(filepath.Join(dimmDir, "ce_count")); err == nil {
			if ue, err := readUintFile(filepath.Join(dimmDir, "ue_count")); err == nil {
				d.CE, d.UE, d.HasCount = ce, ue, true
			}
		}
		out = append(out, d)
	}
	return out
}

// readUintFile 读一个无符号整数文件（sysfs 计数带换行）。
func readUintFile(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(raw))
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s 内容 %q 不是无符号整数",
			filepath.Base(path), truncTag(s))
	}
	return v, nil
}
