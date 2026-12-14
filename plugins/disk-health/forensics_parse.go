package main

// 取证输出解析（纯函数，供单测）：JSON 主路径按 smartctl/nvme-cli 的
// JSON 版式解析，文本回退按 -H 输出解析。字段完整性（complete）与可信
// （trusted/valid）分离：解析不完整 → partial 的 parse_error，但只要有一
// 路可信字段就保留证据（华佗 parse* 同口径）。

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// ---- NVMe（nvme-cli smart-log / error-log JSON） ----

// nvmeSmartLog 是 parseNVMeSmartLog 的中间结论（字段指针 + 完整性）。
type nvmeSmartLog struct {
	CriticalWarning  *uint8
	MediaErrorsTotal *uint64
}

// parseNVMeSmartLog 解析 `nvme smart-log -o json`：
//   - critical_warning 兼容裸标量与展开对象（{"value":…}，部分 nvme-cli 版本）；
//   - media_errors 即介质错误累计。
//
// 返回 (字段, valid=至少一个字段可信, complete=出现的字段全部解析成功)。
func parseNVMeSmartLog(data []byte) (nvmeSmartLog, bool, bool) {
	root, err := decodeForensicObject(data)
	if err != nil {
		return nvmeSmartLog{}, false, false
	}
	var out nvmeSmartLog
	complete := true
	if raw, ok := root["critical_warning"]; ok {
		if object, expanded := rawForensicObject(raw); expanded {
			raw = object["value"]
		}
		if v, valid := parseForensicUint(raw, 8); valid {
			cw := uint8(v)
			out.CriticalWarning = &cw
		} else {
			complete = false
		}
	}
	if raw, ok := root["media_errors"]; ok {
		if v, valid := parseForensicUint(raw, 64); valid {
			out.MediaErrorsTotal = &v
		} else {
			complete = false
		}
	}
	valid := out.CriticalWarning != nil || out.MediaErrorsTotal != nil
	return out, valid, complete
}

// parseNVMeErrorLog 解析 `nvme error-log -e 16 -o json`：兼容顶层数组与
// {"errors":[…]} 包装两种版式；error_count=0 的空条目跳过；常见管理命令
// 噪声（sqid=0 且 sct=0 且 sc∈{1,2}）过滤；最多保留 forensicsMaxErrorLog 条。
func parseNVMeErrorLog(data []byte) ([]NVMeErrorEntry, bool, bool) {
	var rawEntries []json.RawMessage
	if err := decodeForensicJSON(data, &rawEntries); err != nil {
		root, objectErr := decodeForensicObject(data)
		if objectErr != nil {
			return nil, false, false
		}
		raw, ok := root["errors"]
		if !ok || decodeForensicJSON(raw, &rawEntries) != nil {
			return nil, false, false
		}
	}
	if rawEntries == nil {
		return nil, false, false
	}

	entries := make([]NVMeErrorEntry, 0, min(len(rawEntries), forensicsMaxErrorLog))
	complete := true
	for _, raw := range rawEntries {
		entry, keep, valid := parseNVMeErrorEntry(raw)
		if !valid {
			complete = false
			continue
		}
		if keep && len(entries) < forensicsMaxErrorLog {
			entries = append(entries, entry)
		}
	}
	// 有保留条目即视为可用（complete 只影响 partial 判定）。
	return entries, complete || len(entries) != 0, complete
}

// parseNVMeErrorEntry 解析单条错误日志；零值字段（error_count 等）语义
// 与华佗一致：error_count=0 → 空条目（valid，不保留）。
func parseNVMeErrorEntry(data json.RawMessage) (NVMeErrorEntry, bool, bool) {
	entry := NVMeErrorEntry{}
	root, err := decodeForensicObject(data)
	if err != nil {
		return entry, false, false
	}
	errorCount, ok := forensicObjectUint(root, "error_count", 64)
	if !ok {
		return entry, false, false
	}
	if errorCount == 0 {
		return entry, false, true // 空条目：解析成功但不保留
	}
	sct, sc, ok := nvmeStatusFields(root)
	if !ok {
		return entry, false, false
	}
	// sqid 只用于过滤常见管理命令噪声（缺失不否决整条记录）。
	if sqid, hasSQID := forensicObjectUint(root, "sqid", 16); hasSQID &&
		sqid == 0 && sct == 0 && (sc == 0x01 || sc == 0x02) {
		return entry, false, true
	}
	nsid, ok := forensicObjectUint(root, "nsid", 32)
	if !ok {
		return entry, false, false
	}
	lba, ok := forensicObjectUint(root, "lba", 64)
	if !ok {
		return entry, false, false
	}
	return NVMeErrorEntry{
		StatusCodeType: uint8(sct), StatusCode: uint8(sc),
		NSID: uint32(nsid), LBA: lba,
	}, true, true
}

// nvmeStatusFields 提取 (status_code_type, status_code)：兼容 sct/sc、
// status_code_type/status_code 与旧版打包的 status_field（含 phase 位）。
func nvmeStatusFields(root map[string]json.RawMessage) (uint64, uint64, bool) {
	if sct, hasSCT := forensicObjectUint(root, "status_code_type", 8); hasSCT {
		sc, hasSC := forensicObjectUint(root, "status_code", 8)
		return sct, sc, hasSC
	}
	if sct, hasSCT := forensicObjectUint(root, "sct", 8); hasSCT {
		sc, hasSC := forensicObjectUint(root, "sc", 8)
		return sct, sc, hasSC
	}
	statusField, ok := forensicObjectUint(root, "status_field", 16)
	if !ok {
		return 0, 0, false
	}
	if _, hasPhase := root["phase_tag"]; !hasPhase {
		statusField >>= 1 // 旧版把 phase 位打包在 status_field
	}
	return statusField >> 8 & 0x7, statusField & 0xff, true
}

// ---- SCSI/ATA（smartctl JSON） ----

// parseSCSIHealth 解析 `smartctl --health --attributes --log=error --json=c`：
//   - smartctl.exit_status：命令级退出位（回传给调用方合并判定）；
//   - smart_status.passed / smart_status.scsi.asc+ascq：总体健康与 ASC/ASCQ；
//   - temperature、scsi_grown_defect_list、scsi_error_counter_log、
//     scsi_pending_defects：温度/缺陷/错误计数/样例 LBA。
//
// 返回 (证据, trusted=至少一项可信, complete=出现的字段全部解析成功,
// reportedExit=JSON 内报告的退出码)。
func parseSCSIHealth(data []byte) (*SCSIForensics, bool, bool, *uint8) {
	root, err := decodeForensicObject(data)
	if err != nil {
		return nil, false, false, nil
	}
	evidence := &SCSIForensics{}
	complete := true
	var reportedExit *uint8

	if raw, ok := root["smartctl"]; ok {
		smartctl, valid := rawForensicObject(raw)
		if !valid {
			complete = false
		} else if rawExit, ok := smartctl["exit_status"]; ok {
			if v, valid := parseForensicUint(rawExit, 8); valid {
				status := uint8(v)
				reportedExit = &status
			} else {
				complete = false
			}
		}
	}

	if raw, ok := root["smart_status"]; ok {
		status, valid := rawForensicObject(raw)
		if !valid {
			complete = false
		} else {
			if rawPassed, ok := status["passed"]; ok {
				if passed, valid := parseForensicBool(rawPassed); valid {
					evidence.SmartPassed = &passed
				} else {
					complete = false
				}
			}
			if rawSCSI, ok := status["scsi"]; ok {
				scsi, valid := rawForensicObject(rawSCSI)
				if !valid {
					complete = false
				} else {
					asc, hasASC := forensicObjectUint(scsi, "asc", 8)
					ascq, hasASCQ := forensicObjectUint(scsi, "ascq", 8)
					if hasASC && hasASCQ {
						evidence.InformationException = &SCSIInformationException{
							ASC: uint8(asc), ASCQ: uint8(ascq),
						}
					} else if forensicInvalidKey(scsi, "asc", hasASC) ||
						forensicInvalidKey(scsi, "ascq", hasASCQ) {
						complete = false
					}
				}
			}
		}
	}

	if raw, ok := root["temperature"]; ok {
		temperature, valid := rawForensicObject(raw)
		if !valid {
			complete = false
		} else {
			current, hasCurrent := forensicOptionalInt(temperature, "current")
			trip, hasTrip := forensicOptionalInt(temperature, "drive_trip")
			if hasCurrent && hasTrip {
				evidence.Temperature = &SCSITemperature{
					CurrentCelsius: current, TripCelsius: trip,
				}
			} else if forensicInvalidKey(temperature, "current", hasCurrent) ||
				forensicInvalidKey(temperature, "drive_trip", hasTrip) {
				complete = false
			}
		}
	}

	if raw, ok := root["scsi_grown_defect_list"]; ok {
		if v, valid := parseForensicUint(raw, 64); valid {
			evidence.GrownDefectCount = &v
		} else {
			complete = false
		}
	}

	if raw, ok := root["scsi_error_counter_log"]; ok {
		groups, valid := rawForensicObject(raw)
		if !valid {
			complete = false
		} else {
			evidence.Read, complete = parseSCSIErrorGroup(groups, "read", complete)
			evidence.Write, complete = parseSCSIErrorGroup(groups, "write", complete)
			evidence.Verify, complete = parseSCSIErrorGroup(groups, "verify", complete)
		}
	}

	if raw, ok := root["scsi_pending_defects"]; ok {
		pending, valid, pendingComplete := parseSCSIPendingDefects(raw)
		if valid {
			evidence.PendingDefects = pending
		}
		if !pendingComplete {
			complete = false
		}
	}

	return evidence, hasSCSIEvidence(evidence), complete, reportedExit
}

// parseSCSIErrorGroup 解析 scsi_error_counter_log 的一组（read/write/verify）。
func parseSCSIErrorGroup(groups map[string]json.RawMessage, name string, complete bool) (*SCSIErrorStats, bool) {
	raw, ok := groups[name]
	if !ok {
		return nil, complete
	}
	group, valid := rawForensicObject(raw)
	if !valid {
		return nil, false
	}
	stats := &SCSIErrorStats{}
	if rawValue, ok := group["gigabytes_processed"]; ok {
		if v, valid := parseForensicFloat(rawValue); valid && v >= 0 {
			stats.GigabytesProcessed = &v
		} else {
			complete = false
		}
	}
	parseCounter := func(key string, dest **uint64) {
		rawValue, ok := group[key]
		if !ok {
			return
		}
		if v, valid := parseForensicUint(rawValue, 64); valid {
			*dest = &v
		} else {
			complete = false
		}
	}
	parseCounter("errors_corrected_by_eccdelayed", &stats.DelayedCorrections)
	parseCounter("errors_corrected_by_rereads_rewrites", &stats.RereadRewriteCorrections)
	parseCounter("total_uncorrected_errors", &stats.UncorrectedErrors)

	if stats.GigabytesProcessed == nil && stats.DelayedCorrections == nil &&
		stats.RereadRewriteCorrections == nil && stats.UncorrectedErrors == nil {
		return nil, complete
	}
	return stats, complete
}

// parseSCSIPendingDefects 解析 scsi_pending_defects（count + ≤8 条样例
// LBA；table 兼容数组与对象两种版式）。
func parseSCSIPendingDefects(data json.RawMessage) (*SCSIPendingDefects, bool, bool) {
	root, valid := rawForensicObject(data)
	if !valid {
		return nil, false, false
	}
	count, ok := forensicObjectUint(root, "count", 64)
	if !ok {
		return nil, false, false
	}

	lbas := make([]uint64, 0, forensicsMaxErrorLog)
	var sampleLBAs *[]uint64
	complete := true
	if rawTable, ok := root["table"]; ok {
		var table []json.RawMessage
		if decodeForensicJSON(rawTable, &table) == nil {
			if table == nil {
				complete = false
			} else {
				for _, row := range table {
					if len(lbas) >= forensicsMaxErrorLog {
						break
					}
					if len(bytes.TrimSpace(row)) == 0 ||
						bytes.Equal(bytes.TrimSpace(row), []byte("null")) {
						continue
					}
					lba, valid := pendingDefectLBA(row)
					if !valid {
						complete = false
						continue
					}
					lbas = append(lbas, lba)
				}
				sampleLBAs = &lbas
			}
		} else {
			var object map[string]json.RawMessage
			if decodeForensicJSON(rawTable, &object) != nil || object == nil {
				complete = false
			} else {
				keys := make([]int, 0, len(object))
				rows := map[int]json.RawMessage{}
				for key, row := range object {
					index, err := strconv.Atoi(key)
					if err != nil {
						complete = false
						continue
					}
					keys = append(keys, index)
					rows[index] = row
				}
				sort.Ints(keys)
				for _, key := range keys {
					if len(lbas) >= forensicsMaxErrorLog {
						break
					}
					lba, valid := pendingDefectLBA(rows[key])
					if !valid {
						complete = false
						continue
					}
					lbas = append(lbas, lba)
				}
				sampleLBAs = &lbas
			}
		}
	} else if count == 0 {
		sampleLBAs = &lbas // 成功读到空列表（指针空切片，与缺席区分）
	}
	return &SCSIPendingDefects{Count: count, SampleLBAs: sampleLBAs}, true, complete
}

// pendingDefectLBA 从 table 行取 lba 字段。
func pendingDefectLBA(data json.RawMessage) (uint64, bool) {
	row, valid := rawForensicObject(data)
	if !valid {
		return 0, false
	}
	return forensicObjectUint(row, "lba", 64)
}

// hasSCSIEvidence 判断至少产出了一项可信字段。
func hasSCSIEvidence(e *SCSIForensics) bool {
	return e.SmartPassed != nil || e.InformationException != nil ||
		e.Temperature != nil || e.GrownDefectCount != nil ||
		e.Read != nil || e.Write != nil || e.Verify != nil ||
		e.PendingDefects != nil
}

// parseSmartctlHealthText 是老版本 smartctl（无 --json）的 -H 文本回退：
// exit bit3 直接判定健康不达标；否则认总体健康行。认不出 → nil。
func parseSmartctlHealthText(data []byte, exitCode int) *SCSIForensics {
	if exitCode&(1<<3) != 0 {
		passed := false
		return &SCSIForensics{SmartPassed: &passed}
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch strings.TrimSpace(line) {
		case "SMART overall-health self-assessment test result: PASSED",
			"SMART Health Status: OK":
			passed := true
			return &SCSIForensics{SmartPassed: &passed}
		}
	}
	return nil
}

// ---- JSON 辅助（UseNumber + 单值尾随检查，防半截/多值输入） ----

func decodeForensicJSON(data []byte, dest any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func decodeForensicObject(data []byte) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := decodeForensicJSON(data, &object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("expected JSON object")
	}
	return object, nil
}

func rawForensicObject(data json.RawMessage) (map[string]json.RawMessage, bool) {
	object, err := decodeForensicObject(data)
	return object, err == nil
}

func forensicObjectUint(object map[string]json.RawMessage, key string, bits int) (uint64, bool) {
	raw, ok := object[key]
	if !ok {
		return 0, false
	}
	return parseForensicUint(raw, bits)
}

// parseForensicUint 解析 JSON 数值（兼容数字/字符串/0x 十六进制）。
func parseForensicUint(data json.RawMessage, bits int) (uint64, bool) {
	var value any
	if decodeForensicJSON(data, &value) != nil {
		return 0, false
	}
	var text string
	switch typed := value.(type) {
	case json.Number:
		text = typed.String()
	case string:
		text = strings.ReplaceAll(strings.TrimSpace(typed), ",", "")
	default:
		return 0, false
	}
	base := 10
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
		base = 0
	}
	parsed, err := strconv.ParseUint(text, base, bits)
	return parsed, err == nil
}

func forensicOptionalInt(object map[string]json.RawMessage, key string) (int64, bool) {
	raw, ok := object[key]
	if !ok {
		return 0, false
	}
	var value any
	if decodeForensicJSON(raw, &value) != nil {
		return 0, false
	}
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseInt(typed.String(), 10, 64)
		return parsed, err == nil
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func parseForensicFloat(data json.RawMessage) (float64, bool) {
	var value any
	if decodeForensicJSON(data, &value) != nil {
		return 0, false
	}
	var text string
	switch typed := value.(type) {
	case json.Number:
		text = typed.String()
	case string:
		text = strings.TrimSpace(typed)
	default:
		return 0, false
	}
	parsed, err := strconv.ParseFloat(text, 64)
	return parsed, err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0)
}

func parseForensicBool(data json.RawMessage) (bool, bool) {
	var value *bool
	if decodeForensicJSON(data, &value) != nil || value == nil {
		return false, false
	}
	return *value, true
}

// forensicInvalidKey：键存在但解析失败（完整性判定用）。
func forensicInvalidKey(object map[string]json.RawMessage, key string, valid bool) bool {
	_, present := object[key]
	return present && !valid
}
