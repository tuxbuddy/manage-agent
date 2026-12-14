package httpreport

// diagnosis_capability.go required_capability 节点侧前置校验（manage-service#41）：
//
// 控制面诊断模板自带 required_capability（manage-service diagnosis.templates，
// Pull 透传），节点在挂载任何探针之前按本地声明把关，缺能力/被占/被禁一律
// 结构化拒收回执，绝不执行到一半失败（docs/DIAGNOSIS.md 节点契约：
// 「节点若不具备 required_capability，直接以 failed 回传，不得挂载探针」）：
//
//  1. 能力声明存在：真相源是 sensor 清单 capabilities.probes[].capability
//     （plugins/ebpf-sensor/ebpf_sensor.yml #64，与控制面 required_capability
//     契约名逐字一致，cmd/sensor/manifest_test.go 对账）；清单不可读时退化为
//     内置契约表（四个诊断能力名，见 defaultDiagnosisCapabilities）；
//  2. 探针租约未被他人占用：/run/system-monitor-probe/probe.lease（跨仓
//     JSON 契约，plugins/ebpf-sensor internal/lease 同源）。占用口径对齐
//     system-monitor#50 —— 他人持有且未过期、持有者存活 ⇒ unsupported；
//     本仓 sensor 自持（常驻探针同 owner 可续写）不构成冲突；
//  3. 本地策略放行：既有 CheckAction("diagnosis.probe") / CheckTimeout 闸
//     （DENIED_BY_LOCAL_POLICY，见 execute 后续步骤）。
//
// 拒收回执走既有 report 路径：status=failed + message=
// "unsupported capability=<name>: <detail>"，unload_confirmed 如实为 true
// （节点从未挂载探针）——与 DENIED_BY_LOCAL_POLICY、quality=unsupported
// 同一「显式降级」口径，控制面 GET /api/v1/diagnosis-tasks/:id 可查。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// probeLeaseDefaultPath 探针租约文件约定路径（跨仓契约
// system-monitor docs/probe-ownership.md；与 plugins/ebpf-sensor
// internal/lease DefaultPath 同源——该包在插件模块 internal 下，主模块
// 不可 import，这里按同一 JSON 契约只读消费）。
const probeLeaseDefaultPath = "/run/system-monitor-probe/probe.lease"

// leaseOwnerSensor 本仓 ebpf-sensor 的租约持有者标识（同 lease.OwnerSensor）：
// 自持租约允许诊断探针续用，不构成占用。
const leaseOwnerSensor = "manage-agent/ebpf-sensor"

// defaultDiagnosisCapabilities 内置能力契约表：sensor 清单不可读时的退化
// 判据。四个诊断能力名与 ebpf_sensor.yml capabilities.probes 逐字一致
// （manifest_test.go TestManifestDiagnosisCapabilityNames 对账），此处镜像
// 仅为「清单缺失 ≠ 能力缺失」的保守回退——清单可读时以清单为真相源。
var defaultDiagnosisCapabilities = map[string]bool{
	"ebpf.oncpu":   true,
	"ebpf.offcpu":  true,
	"ebpf.blockio": true,
	"ebpf.net":     true,
}

// sensorManifest 是 sensor 清单里与前置校验相关的子集（exec_path 等
// 其余字段由 resolveSensor 按需解析，互不影响）。
type sensorManifest struct {
	Capabilities struct {
		Probes []struct {
			Probe      string `yaml:"probe"`
			Capability string `yaml:"capability"`
		} `yaml:"probes"`
	} `yaml:"capabilities"`
}

// localCapabilitySet 返回节点本地声明的能力集合与来源（manifest/builtin）。
// plugins_conf_dir 下存在清单且声明了能力时以清单为真相源（清单里没有的
// 能力 ⇒ 节点不具备，前置校验据此拒收）；清单缺失/无能力块时退化为内置
// 契约表——「没有声明信息」不等于「声明了不存在」，由 sensor 挂载时按
// 真实探测结果兜底。
func (e *diagnosisExecutor) localCapabilitySet() (map[string]bool, string) {
	if dir := strings.TrimSpace(e.cfg.PluginsConfDir); dir != "" {
		for _, name := range []string{"ebpf_sensor.yaml", "ebpf_sensor.yml"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			var doc sensorManifest
			if err := yaml.Unmarshal(data, &doc); err != nil {
				continue
			}
			set := make(map[string]bool, len(doc.Capabilities.Probes))
			for _, probe := range doc.Capabilities.Probes {
				if capability := strings.TrimSpace(probe.Capability); capability != "" {
					set[capability] = true
				}
			}
			if len(set) > 0 {
				return set, "manifest"
			}
		}
	}
	return defaultDiagnosisCapabilities, "builtin"
}

// probeLeaseHolder 是租约文件的读取视图（跨仓 JSON 契约子集）。
type probeLeaseHolder struct {
	Owner     string `json:"owner"`
	PID       int    `json:"pid"`
	StartTime uint64 `json:"starttime,omitempty"`
	ExpiresAt string `json:"expires_at"`
}

// probeLeaseConflict 判断探针租约是否被「他人」占用（system-monitor#50
// 口径：占用 ⇒ unsupported）。返回 (占用?, 供回执的占用者说明)。
//
// 不构成冲突的情形（任一命中即放行，与 lease 包失效判定同口径）：
//   - 文件不存在 / 非法 JSON / owner 缺失或为本仓 sensor；
//   - expires_at 缺失、非法或已过期（可回收）；
//   - 持有者 pid 不存活（kill(pid,0)；EPERM = 存在但无权限，保守算活）；
//   - starttime 与 /proc/<pid>/stat 不一致（PID 已被无关进程复用）。
//
// 读取失败（权限/hidepid/非 Linux）按「不可判定」放行：前置校验只拦
// 「确定被占」，真实冲突由 sensor 挂载时的租约闸兜底（不会半执行）。
func probeLeaseConflict(path string) (bool, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, ""
	}
	var holder probeLeaseHolder
	if err := json.Unmarshal(data, &holder); err != nil {
		return false, ""
	}
	if holder.Owner == "" || holder.Owner == leaseOwnerSensor {
		return false, ""
	}
	expires, err := time.Parse(time.RFC3339, holder.ExpiresAt)
	if err != nil || !expires.After(time.Now()) {
		return false, "" // 过期/缺失：视为已失效可回收
	}
	if holder.PID <= 0 || !pidAlive(holder.PID) {
		return false, ""
	}
	// starttime 防 PID 复用（仅 /proc 可读的 Linux 生效；缺失退化为仅 pid
	// 判定并标记 degraded，与 lease 包「保守认为持有者在」同一方向）。
	if holder.StartTime > 0 {
		if started := procStartTime(holder.PID); started > 0 && started != holder.StartTime {
			return false, ""
		}
	}
	return true, fmt.Sprintf("probe lease held by %s (pid %d) until %s",
		holder.Owner, holder.PID, holder.ExpiresAt)
}

// pidAlive 判断进程是否存活（kill(pid,0) 语义；EPERM = 存在但无权限发
// 信号，按存活保守处理，与 lease 包口径一致）。
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return err == syscall.EPERM
}

// procStartTime 读 /proc/<pid>/stat 第 22 字段（进程启动时钟节拍）。非
// Linux / 不可读（hidepid 等）返回 0，调用方退化为仅 pid 判定。
func procStartTime(pid int) uint64 {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// comm 字段可含空格与括号：从最后一个 ')' 之后切字段，其后第一个
	// 字段是第 3 字段（state），starttime 是第 22 字段 ⇒ 下标 19。
	text := string(data)
	end := strings.LastIndex(text, ")")
	if end < 0 || end+1 >= len(text) {
		return 0
	}
	fields := strings.Fields(text[end+1:])
	const starttimeFieldIndex = 22 - 3
	if len(fields) <= starttimeFieldIndex {
		return 0
	}
	var started uint64
	if _, err := fmt.Sscanf(fields[starttimeFieldIndex], "%d", &started); err != nil {
		return 0
	}
	return started
}

// capabilityReject required_capability 前置校验：返回空串 = 通过；否则返回
// 可直接放进回执的结构化拒绝消息（reason=unsupported capability=<name>）。
// 顺序：能力声明存在 → 租约未被他人占用（本地策略闸在 execute 后续步骤）。
func (e *diagnosisExecutor) capabilityReject(task DiagnosisTask,
	tpl diagnosisTemplate,
) string {
	capability := strings.TrimSpace(task.RequiredCapability)
	if capability == "" {
		// 控制面旧任务未带字段时按本地模板镜像表兜底（同一契约名）。
		capability = strings.TrimSpace(tpl.RequiredCapability)
	}
	if capability == "" {
		return "" // 任务与模板均未声明能力要求：无从校验，不拦
	}
	declared, source := e.localCapabilitySet()
	if !declared[capability] {
		return fmt.Sprintf(
			"unsupported capability=%s: not declared by local capability source (%s)",
			capability, source)
	}
	if held, detail := probeLeaseConflict(e.probeLeasePath); held {
		return fmt.Sprintf("unsupported capability=%s: %s", capability, detail)
	}
	return ""
}
