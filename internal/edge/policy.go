package edge

import (
	"fmt"
	"strings"

	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// 离线窗口的本地策略闸门（manage-agent#43，语义与 #29 对齐）：
//
//   - 只读白名单先行——离线时节点只被允许做「采集/诊断」这类只读动作，
//     任何变更类动作（restart / upgrade / config_push …）直接拒绝，
//     即使本地策略 enable=false 也不放行（离线自治的硬约束）；
//   - 白名单内的动作再过本地策略 CheckAction——控制面可经 deny_actions
//     进一步收紧（本地策略优先级不变，#29）。
//
// 拒绝消息走 policy.Decision.Message()，带稳定的 DENIED_BY_LOCAL_POLICY
// 前缀，控制面据此区分「节点拒了」与「执行失败」。
const (
	// ReasonNotReadOnly 是离线窗口拒绝非只读动作的稳定原因码。
	ReasonNotReadOnly = "offline_action_not_read_only"
	// ReasonCommandNotReadOnly 是计划命令未命中只读前缀白名单的原因码。
	ReasonCommandNotReadOnly = "offline_command_not_read_only"
)

// readOnlyActions 是离线窗口放行的动作白名单（只读）。
// 与 LocalPlanConfig.Kind 对齐；新增只读动作在此登记。
var readOnlyActions = map[string]bool{
	"collect_metric": true, // 周期采集
	"diag_snapshot":  true, // 诊断快照
	"plugin_collect": true, // 驱动已有插件采集（只读）
}

// readOnlyCommandPrefixes 是计划命令的只读前缀白名单：命令按 shell 分词
// 后逐段匹配（支持管道/&& 连接的复合命令），任一段未命中即拒绝。
// 有意保持保守——诊断类只读命令放行，变更类（reboot/mkfs/rm/dd …）
// 一律拒绝；命中不了的命令请走插件（plugin 字段）或扩充本表。
var readOnlyCommandPrefixes = []string{
	"cat ", "cat", "head ", "tail ", "grep ", "awk ", "sed -n", "wc ",
	"df", "du ", "free", "vmstat", "iostat", "mpstat", "sar ",
	"uptime", "uname", "hostname", "lscpu", "lsblk", "lsmod", "lsof ",
	"ps ", "pstree", "top -b", "htop", "dmesg", "journalctl",
	"ip ", "ss ", "netstat", "ethtool ", "route", "arp", "nstat",
	"mount", "findmnt", "ls -", "stat ", "file ", "readlink",
	"getent", "id", "who", "w", "last", "date", "cal",
	"systemctl status", "systemctl is-active", "systemctl list",
	"rpm -q", "dpkg -l", "dpkg -s", "apt list", "yum list", "dnf list",
	"smartctl", "nvme ", "mdadm ", "vgdisplay", "lvdisplay", "pvdisplay",
	"blkid", "fdisk -l", "parted -l", "numactl", "lscpu", "nproc",
	"printenv", "sysctl ", "ulimit", "pwd", "echo", "true", "test ",
	"cat /proc", "cat /sys", "ls /proc", "ls /sys",
}

// CheckOfflineAction 裁决一个离线窗口内的动作。
//
// 动作必须命中只读白名单（否则以 ReasonNotReadOnly 拒绝），随后再过
// 本地策略 CheckAction（本地策略可继续收紧；nil 引擎等价于放行）。
// 返回的 Decision.Message() 带 DENIED_BY_LOCAL_POLICY 前缀。
func CheckOfflineAction(pol *policy.Engine, action string) policy.Decision {
	action = strings.TrimSpace(action)
	if !readOnlyActions[action] {
		return policy.Decision{
			Allowed: false,
			Reason:  ReasonNotReadOnly,
			Detail: fmt.Sprintf("action %q is not in the offline read-only whitelist (%s)",
				action, strings.Join(readOnlyActionNames(), ", ")),
		}
	}
	if pol != nil {
		return pol.CheckAction(action)
	}
	return policy.Decision{Allowed: true}
}

// CheckOfflineCommand 裁决一条计划要执行的 shell 命令：先过只读前缀
// 白名单，再过本地策略 CheckCommand。
func CheckOfflineCommand(pol *policy.Engine, command string) policy.Decision {
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return policy.Decision{
			Allowed: false,
			Reason:  policy.ReasonCommandDenied,
			Detail:  "empty command",
		}
	}
	if !isReadOnlyCommand(cmd) {
		return policy.Decision{
			Allowed: false,
			Reason:  ReasonCommandNotReadOnly,
			Detail: fmt.Sprintf("command %q is not covered by the offline read-only prefix whitelist",
				command),
		}
	}
	if pol != nil {
		return pol.CheckCommand(cmd)
	}
	return policy.Decision{Allowed: true}
}

// isReadOnlyCommand 按 shell 分词逐段匹配只读前缀（复合命令每段都要过）。
func isReadOnlyCommand(cmd string) bool {
	segments := strings.FieldsFunc(cmd, func(r rune) bool {
		return r == '|' || r == ';' || r == '&' || r == '\n'
	})
	checked := 0
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		checked++
		if !matchReadOnlyPrefix(seg) {
			return false
		}
	}
	return checked > 0
}

// matchReadOnlyPrefix 单段命令是否命中只读前缀表。
func matchReadOnlyPrefix(seg string) bool {
	for _, prefix := range readOnlyCommandPrefixes {
		prefix = strings.TrimSpace(prefix)
		if prefix == "" {
			continue
		}
		if seg == prefix || strings.HasPrefix(seg, prefix) {
			return true
		}
	}
	return false
}

// readOnlyActionNames 返回白名单动作名（告警消息用，顺序稳定）。
func readOnlyActionNames() []string {
	names := make([]string, 0, len(readOnlyActions))
	for _, n := range []string{"collect_metric", "diag_snapshot", "plugin_collect"} {
		if readOnlyActions[n] {
			names = append(names, n)
		}
	}
	return names
}
