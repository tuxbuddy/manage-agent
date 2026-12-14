package main

// hwmon 温度/电压/风扇采集源（issue #58，Epic#13 第 5 源）：读
// /sys/class/hwmon/hwmon*/ 的 temp*_input / in*_input / fan*_input 与
// 对应 *label，按芯片（chip）归组；温度阈值（temp*_max / temp*_crit，
// sysfs 缺省时用保守默认值）越界计入 disk_health.risk（判据 3）。
//
// 边界（不伪造能力）：hwmon class 缺失（内核未暴露 / 容器未挂载）时
// Available=false + 结构化原因，指标面显式 unavailable，绝不伪造读数。
//
// 有界性：芯片 ≤ maxHwmonChips、单芯片每类传感器 ≤ maxHwmonSensorsPerClass，
// 标签值经 truncTag 截断（防单帧膨胀）。

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// maxHwmonChips 是单次采集的 hwmon 芯片上限（现实 1~6 个）。
	maxHwmonChips = 16
	// maxHwmonSensorsPerClass 是单芯片单类（temp/in/fan）传感器上限。
	maxHwmonSensorsPerClass = 8

	// 温度阈值缺省值（sysfs 未提供 temp*_max/temp*_crit 时的保守口径，
	// 毫摄氏度）：NVMe 等驱动常只给读数不给阈值。
	hwmonDefaultWarnMilliC = 70000 // warn ≥ 70℃
	hwmonDefaultCritMilliC = 85000 // critical ≥ 85℃
)

// HwmonTemp 是一个温度传感器（毫摄氏度 + 可选 sysfs 阈值）。
type HwmonTemp struct {
	Input     string // "temp1"
	Label     string // temp1_label（缺省用 Input）
	MilliC    int64
	MaxMilliC  *int64 // temp*_max（缺省 nil）
	CritMilliC *int64 // temp*_crit（缺省 nil）
}

// HwmonSensor 是电压/风扇传感器（无风险阈值语义，仅指标）。
type HwmonSensor struct {
	Input string // "in1" / "fan1"
	Label string // *label（缺省用 Input）
	Value int64  // in: 毫伏；fan: RPM（fan*_input 单位即 RPM）
}

// HwmonChip 是一个 hwmon 芯片（coretemp / nvme / nct…）。
type HwmonChip struct {
	ID   string // "hwmon0"
	Name string // name 文件（芯片名；缺省用目录名）
	// DeviceBase 是 device 符号链接的 basename（芯片归属的设备，
	// 如 nvme0 / sda；无链接为空——平台芯片）。
	DeviceBase string
	Temps      []HwmonTemp
	Ins        []HwmonSensor
	Fans       []HwmonSensor
	Note       string // 单传感器读取失败等附注（不吞错）
}

// HwmonResult 是一轮 hwmon 采集结论。
type HwmonResult struct {
	Available bool
	Reason    string // 不可用原因（Available=false 时非空）
	Note      string // 部分芯片不可读等附注（Available=true 时可非空）
	Chips     []HwmonChip
}

var (
	hwmonDirRe   = regexp.MustCompile(`^hwmon\d+$`)
	tempInputRe  = regexp.MustCompile(`^(temp\d+)_input$`)
	inInputRe    = regexp.MustCompile(`^(in\d+)_input$`)
	fanInputRe   = regexp.MustCompile(`^(fan\d+)_input$`)
	nvmeCtrlRe   = regexp.MustCompile(`^nvme\d+$`)
)

// collectHwmon 读取 hwmon class 树（root 形如 /sys/class/hwmon）。
// 纯读取 + 解析，单测用 fixture 树覆盖。
func collectHwmon(root string) HwmonResult {
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return HwmonResult{Reason: "hwmon sysfs 不存在: " + root +
				"（内核未暴露 /sys/class/hwmon 或容器未挂载）"}
		}
		return HwmonResult{Reason: "读取 hwmon sysfs 失败: " + firstLine(err.Error())}
	}
	var res HwmonResult
	var failures []string
	for _, e := range entries {
		if !e.IsDir() || !hwmonDirRe.MatchString(e.Name()) {
			continue
		}
		if len(res.Chips) >= maxHwmonChips {
			break
		}
		chip, err := readHwmonChip(filepath.Join(root, e.Name()), e.Name())
		if err != nil {
			failures = append(failures, e.Name()+": "+firstLine(err.Error()))
			continue
		}
		res.Chips = append(res.Chips, chip)
	}
	switch {
	case len(res.Chips) > 0:
		res.Available = true
		var notes []string
		if len(failures) > 0 {
			notes = append(notes, "部分 hwmon 芯片不可读: "+strings.Join(failures, "; "))
		}
		for _, c := range res.Chips {
			if c.Note != "" {
				notes = append(notes, c.ID+": "+c.Note)
			}
		}
		if len(notes) > 0 {
			res.Note = strings.Join(notes, "; ")
		}
	case len(failures) > 0:
		res.Reason = "hwmon 芯片不可读: " + strings.Join(failures, "; ")
	default:
		res.Reason = "hwmon class 下无 hwmon* 芯片（内核未暴露 hwmon）"
	}
	return res
}

// readHwmonChip 读单个芯片目录：name/device/三类传感器。目录不可读返回
// 错误（调用方记入失败）；单传感器失败记入 chip.Note（不吞错，但不让
// 一个坏传感器丢掉整颗芯片）。
func readHwmonChip(dir, id string) (HwmonChip, error) {
	name := id
	if raw, err := os.ReadFile(filepath.Join(dir, "name")); err == nil {
		if s := strings.TrimSpace(string(raw)); s != "" {
			name = truncTag(s)
		}
	}
	// device 符号链接：芯片到设备的归属（温度风险归属用；读不到即平台芯片）。
	deviceBase := ""
	if target, err := os.Readlink(filepath.Join(dir, "device")); err == nil {
		deviceBase = filepath.Base(target)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return HwmonChip{}, err
	}
	chip := HwmonChip{ID: id, Name: name, DeviceBase: deviceBase}
	var notes []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		fname := e.Name()
		switch {
		case tempInputRe.MatchString(fname):
			if len(chip.Temps) >= maxHwmonSensorsPerClass {
				continue
			}
			prefix := strings.TrimSuffix(fname, "_input")
			t, note, err := readHwmonTemp(dir, prefix)
			if err != nil {
				notes = append(notes, prefix+": "+firstLine(err.Error()))
				continue
			}
			if note != "" {
				notes = append(notes, note)
			}
			chip.Temps = append(chip.Temps, t)
		case inInputRe.MatchString(fname):
			if len(chip.Ins) >= maxHwmonSensorsPerClass {
				continue
			}
			prefix := strings.TrimSuffix(fname, "_input")
			s, err := readHwmonSensor(dir, prefix)
			if err != nil {
				notes = append(notes, prefix+": "+firstLine(err.Error()))
				continue
			}
			chip.Ins = append(chip.Ins, s)
		case fanInputRe.MatchString(fname):
			if len(chip.Fans) >= maxHwmonSensorsPerClass {
				continue
			}
			prefix := strings.TrimSuffix(fname, "_input")
			s, err := readHwmonSensor(dir, prefix)
			if err != nil {
				notes = append(notes, prefix+": "+firstLine(err.Error()))
				continue
			}
			chip.Fans = append(chip.Fans, s)
		}
	}
	chip.Note = truncTag(strings.Join(notes, "; "))
	return chip, nil
}

// readHwmonTemp 读一个温度传感器：*_input 必读（失败返回错误），
// *_label 缺省用前缀；*_max / *_crit 存在才解析，解析失败记入 note
// （阈值降级为缺省口径，不中断采集）。
func readHwmonTemp(dir, prefix string) (HwmonTemp, string, error) {
	v, err := readInt64File(filepath.Join(dir, prefix+"_input"))
	if err != nil {
		return HwmonTemp{}, "", err
	}
	t := HwmonTemp{Input: prefix, Label: prefix, MilliC: v}
	if raw, err := os.ReadFile(filepath.Join(dir, prefix+"_label")); err == nil {
		if s := strings.TrimSpace(string(raw)); s != "" {
			t.Label = truncTag(s)
		}
	}
	var notes []string
	if max, err := readInt64File(filepath.Join(dir, prefix+"_max")); err == nil {
		t.MaxMilliC = &max
	} else if !os.IsNotExist(err) {
		notes = append(notes, prefix+"_max: "+firstLine(err.Error()))
	}
	if crit, err := readInt64File(filepath.Join(dir, prefix+"_crit")); err == nil {
		t.CritMilliC = &crit
	} else if !os.IsNotExist(err) {
		notes = append(notes, prefix+"_crit: "+firstLine(err.Error()))
	}
	return t, strings.Join(notes, "; "), nil
}

// readHwmonSensor 读电压/风扇传感器（*_input 必读，*_label 缺省用前缀）。
func readHwmonSensor(dir, prefix string) (HwmonSensor, error) {
	v, err := readInt64File(filepath.Join(dir, prefix+"_input"))
	if err != nil {
		return HwmonSensor{}, err
	}
	s := HwmonSensor{Input: prefix, Label: prefix, Value: v}
	if raw, err := os.ReadFile(filepath.Join(dir, prefix+"_label")); err == nil {
		if str := strings.TrimSpace(string(raw)); str != "" {
			s.Label = truncTag(str)
		}
	}
	return s, nil
}

// readInt64File 读一个有符号整数文件（温度可为负，如 -5000 毫摄氏度）。
func readInt64File(path string) (int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(raw))
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s 内容 %q 不是整数", filepath.Base(path), truncTag(s))
	}
	return v, nil
}

// tempThresholds 解析单传感器的 warn/crit 阈值（℃）。口径：
//   - warn = temp*_max ?? 默认 warn；
//   - crit = temp*_crit ?? temp*_max ?? 默认 crit；
//   - warn 不高于 crit（芯片只给一个上限时同点触发，不出现 crit<warn 的
//     倒挂）。
func tempThresholds(t HwmonTemp) (warnAt, critAt float64) {
	warnAt = float64(hwmonDefaultWarnMilliC) / 1000
	if t.MaxMilliC != nil {
		warnAt = float64(*t.MaxMilliC) / 1000
	}
	critAt = float64(hwmonDefaultCritMilliC) / 1000
	if t.CritMilliC != nil {
		critAt = float64(*t.CritMilliC) / 1000
	} else if t.MaxMilliC != nil {
		critAt = float64(*t.MaxMilliC) / 1000
	}
	if warnAt > critAt {
		warnAt = critAt
	}
	return warnAt, critAt
}
