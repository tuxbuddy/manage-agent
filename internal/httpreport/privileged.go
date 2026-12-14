package httpreport

import (
	"path"
	"strings"

	"github.com/oekit/logx"
)

// 特权执行面与普通采集面的隔离（issue #5）。
//
// agent 在节点上有两个执行面：
//
//   - **普通采集面**：插件子进程、内置指标/清单采集、容器内诊断命令。
//     只读、无特权语义；即便被攻破也只能产出数据，拿不到宿主机权限。
//   - **特权执行面**：hostRoot（k8s 下通常是 /host）指向宿主机根时的
//     命令通道。该面以宿主机视角执行命令，是全 agent 最敏感的执行路径。
//
// 隔离纪律：
//  1. 特权面不接受任意 shell 字符串：hostRoot 生效时，命令行必须命中
//     argv 白名单（defaultHostCommandPatterns + command_host_allow 扩展，
//     command_host_deny 优先拒绝）才执行，否则以结构化 denied 回执。
//  2. 白名单按「逐 token 精确匹配 + 单 token glob」工作，`; | && $( )`
//     等拼接出来的提权链无法命中任何白名单形态——采集面即使被攻破，
//     也无法借道特权面获得宿主机权限（见 docs/privileged-exec.md §验证）。
//  3. 采集面（插件 SDK / datachan / 采集循环）在结构上没有任何指向特权
//     执行器的引用：插件进程只能通过 Unix socket 提交遥测字节，不存在
//     「插件 → 执行命令」的消息通路。
//  4. 每次特权执行（允许或拒绝）都写结构化审计日志（plane="host"），
//     与节点本地策略（manage-agent#29）叠加构成 Capability Contract 的
//     节点侧半边：控制面授意 + 本地白名单 + 本地策略三者齐备才放行。

// defaultHostCommandPatterns 是特权面的内置只读诊断白名单。
//
// 语法：每个 entry 是若干空格分隔的 token，与命令行的 token 一一对应；
// 单个 token 内支持 glob（path.Match 语义，`*` 不跨 token），因此
// `df -h /` 不会命中 `df -*`，`a; b`、`a | b`、`a $(b)` 这类多 token
// 提权形态只能靠显式列出才可能放行。内置集合刻意保守：只覆盖
// 只读诊断；需要更多命令时用 command_host_allow 显式扩展。
//
// 目录前缀形态（issue #60）：以 `/*` 结尾且含 `/` 的 pattern token 按
// 目录前缀匹配（先 path.Clean 掉 `..` 再比前缀），因此 `/var/log/nginx/
// access.log` 能命中 `tail -n * /var/log/*`，而 `/var/log/../../etc/shadow`
// Clean 后前缀不再匹配、仍然拒绝。
var defaultHostCommandPatterns = []string{
	// 文件系统 / 内存 / 负载
	"df",
	"df -*",
	"df -* *",
	"free",
	"free -*",
	"free -* *",
	"uptime",
	"mount",
	"lsblk",
	"lsblk -*",
	"lsblk -* *",
	// 系统 / 内核信息
	"uname",
	"uname -*",
	"hostname",
	"hostname -*",
	"date",
	"dmesg",
	"dmesg -*",
	"dmesg -* *",
	// 日志（路径收敛在只读非敏感前缀，见目录前缀形态说明）
	"tail /var/log/*",
	"tail -n * /var/log/*",
	"tail -f /var/log/*",
	"cat /var/log/*",
	"tail -n * /var/tmp/*",
	"tail -n * /opt/*",
	"tail -n * /srv/*",
	"tail -n * /data/*",
	"journalctl",
	"journalctl -*",
	"journalctl -* *",
	"journalctl -* * *",
	"journalctl -* * * *",
	// 进程 / 服务观测（只读子命令）
	"ps",
	"ps -*",
	"ps -* *",
	"ps aux *",
	"systemctl status *",
	"systemctl is-active *",
	"systemctl is-enabled *",
	"systemctl list-units",
	"systemctl list-units -*",
	"systemctl list-units -* *",
	"systemctl list-timers",
	"systemctl list-timers -*",
	// 网络 / 连通性
	"ip addr",
	"ip addr *",
	"ip link",
	"ip link *",
	"ip route",
	"ip route *",
	"ss -nutlp",
	"ping -c * *",
	// 网卡统计（issue #60：内置网卡丢包排查）
	"ethtool -S *",
	// 审计规则与报表（issue #60：内置监控文件/时间修改、查看审计事件）
	"auditctl -w * -p * -k *",
	"auditctl -l",
	"aureport -k --start *",
	// 发行版信息（issue #60：内置主机信息）
	"head -n * /etc/os-release",
}

// matchHostCommandPattern 按 token 对齐匹配一个白名单条目：
// token 数必须相等，除最后一个 token 外逐个 glob 匹配（最后一个也
// glob，但 `*` 不会吞掉多个 token，防止「前缀 + 任意尾巴」绕过）。
func matchHostCommandPattern(pattern string, tokens []string) bool {
	parts := strings.Fields(pattern)
	if len(parts) != len(tokens) {
		return false
	}
	for i, want := range parts {
		if want == "*" {
			continue // 精确匹配任意单 token
		}
		// 目录前缀形态：`/var/log/*` 这类 pattern 按前缀匹配（允许嵌套
		// 子路径），token 先 Clean 掉 `..`，防穿越出前缀目录。
		if strings.HasSuffix(want, "/*") && strings.Contains(want, "/") {
			prefix := strings.TrimSuffix(want, "*") // 保留结尾斜杠：/var/log/
			cleaned := path.Clean(tokens[i])
			if strings.HasPrefix(cleaned, prefix) {
				continue
			}
			return false
		}
		ok, err := path.Match(want, tokens[i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// dequoteToken 去掉 token 外层包裹的一对引号：控制面 Render 对参数值统一
// 加单引号（`tail -n '200' '/var/log/x'`），白名单按去引号后的 argv 形态
// 匹配才对得上。元字符闸门在去引号**之前**按原始 token 执行——引号藏不住
// `;|$()`（ContainsAny 扫的是原始字符串），去引号只影响白名单匹配，
// 不放宽任何硬闸。
func dequoteToken(tok string) string {
	if len(tok) >= 2 {
		if (tok[0] == '\'' && tok[len(tok)-1] == '\'') ||
			(tok[0] == '"' && tok[len(tok)-1] == '"') {
			return tok[1 : len(tok)-1]
		}
	}
	return tok
}

// hostCommandDecision 是特权面裁决结果。
type hostCommandDecision struct {
	Allowed bool
	Reason  string // 拒绝原因（denied 回执的 Error 字段）
}

// hostShellMetachars 是特权面一律拒绝的 shell 元字符：管道 / 顺序执行 /
// 命令替换 / 重定向只会出现在提权链里；宿主机诊断命令是简单的 argv
// 形态，不需要它们。引号不在拒绝之列（如 journalctl --since "1 hour ago"），
// 是否放行交给白名单按 token 判定。
const hostShellMetachars = ";|&`$><()"

// checkHostCommand 裁决一条命令能否进入特权执行面。
// 含 shell 元字符或换行的命令、命中 denyPatterns 的命令（优先于一切白名单）
// 一律拒绝；未命中任何内置或扩展白名单同样拒绝——特权面默认拒绝，
// 扩展必须显式声明。
func checkHostCommand(commandLine string, allowPatterns, denyPatterns []string) hostCommandDecision {
	// 换行是 sh 的命令分隔符，而 strings.Fields 也按换行切 token——
	// 不拦的话 `df -h\nid` 会以 3 个 token 命中 `df -* *`，sh 却执行
	// 两条命令（issue #60 复核时发现的旁路，一并封死）。控制面的多段
	// 内置命令在下发前已拆成单行 action，特权面只接收单行命令。
	if strings.ContainsAny(commandLine, "\n\r") {
		return hostCommandDecision{Reason: "command contains line breaks, which are never allowed in the privileged plane (multi-line commands must be split into separate actions)"}
	}
	tokens := strings.Fields(strings.TrimSpace(commandLine))
	if len(tokens) == 0 {
		return hostCommandDecision{Reason: "empty command"}
	}
	for _, token := range tokens {
		if strings.ContainsAny(token, hostShellMetachars) {
			return hostCommandDecision{Reason: "command contains shell metacharacters, which are never allowed in the privileged plane: " + token}
		}
	}
	// 白名单按去引号后的 argv 形态匹配（控制面 Render 统一给参数值加
	// 单引号）；元字符闸门已在原始 token 上执行过，去引号不放宽硬闸。
	matchTokens := make([]string, len(tokens))
	for i, token := range tokens {
		matchTokens[i] = dequoteToken(token)
	}
	for _, pattern := range denyPatterns {
		if matchHostCommandPattern(pattern, matchTokens) {
			return hostCommandDecision{Reason: "command matches host deny pattern: " + pattern}
		}
	}
	for _, pattern := range allowPatterns {
		if matchHostCommandPattern(pattern, matchTokens) {
			return hostCommandDecision{Allowed: true}
		}
	}
	return hostCommandDecision{Reason: "command is not in the host (privileged) whitelist; " +
		"add the exact argv form to control_plane.command_host_allow in the agent config.yaml " +
		"(node-local config, changed by the node admin via config push), or run it without command_host_root"}
}

// auditHostCommand 写特权面审计日志。允许与拒绝都记录：拒绝记录是
// 「采集面试图越权」的可观测信号。
func auditHostCommand(log logx.Logger, allowed bool, actionID uint64, commandLine, reason string) {
	if log == nil {
		return
	}
	level := log.Info
	if !allowed {
		level = log.Warn
	}
	level("privileged command audit",
		"plane", "host",
		"action_id", actionID,
		"command", commandLine,
		"allowed", allowed,
		"reason", reason)
}
