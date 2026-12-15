package bridge

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// 回环安全校验（#96/#97 验收：仅监听 127.0.0.1，不暴露对外端口）。
//
// 覆盖面（黑名单式校验 + 缺省 fail-closed，如实注明）：
//   - endpoint 型：URL host 必须是回环字面量（127.0.0.0/8、::1）或
//     "localhost"（不解析 DNS——hostname 形态只认 localhost 本名，
//     其余 hostname 一律拒绝，避免被非回环解析绕过）。
//   - exec 型：从启动 args 解析 --web.listen-address / -web.listen-address
//     （kingpin 两种横线形态、=VALUE 与空格分隔两种写法都识别）：
//     任一值非回环（含 ":port" 空 host 的全接口绑定、0.0.0.0、网卡 IP、
//     其他 hostname）→ 直接拒绝该 exporter 并记 unsupported；
//     完全未出现该 flag → 无法证明回环（上游默认绑定多为 ":port" 全接口，
//     如 node_exporter :9100 / blackbox :9115）→ 按 fail-closed 拒绝。
//     未覆盖的旁路（如实注明）：exporter 若经配置文件内的其他监听项
//     （如 blackbox 的 --config.file）绑非回环，args 校验看不到——因此
//     实例 yml 里 --config.file 等文件内容也必须只配回环监听，README 已写明。

// NotLoopbackError 表示显式给出了非回环绑定地址。
type NotLoopbackError struct{ Value string }

func (e *NotLoopbackError) Error() string {
	return fmt.Sprintf("listen address %q is not loopback: exporter must bind 127.0.0.1 only", e.Value)
}

// UnverifiableError 表示 args 里没有任何监听地址声明，无法证明回环绑定。
type UnverifiableError struct{ Detail string }

func (e *UnverifiableError) Error() string { return e.Detail }

// LoopbackError 表示 endpoint URL 不是回环地址。
type LoopbackError struct{ Value string }

func (e *LoopbackError) Error() string {
	return fmt.Sprintf("endpoint %q is not loopback: only 127.0.0.0/8, ::1 or localhost is allowed", e.Value)
}

// listenFlagName 是各上游 exporter 通用的监听地址 flag 名
// （node/blackbox/ipmi/nvidia 为 --web.listen-address，process-exporter 为
// 单横线 -web.listen-address，kingpin 两种形态等价）。
const listenFlagName = "web.listen-address"

// isLoopbackHost 判定 host 是否回环：localhost 本名、127.0.0.0/8、::1。
func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateLoopbackURL 校验 endpoint URL：scheme 必须 http/https、host 必须回环。
// 返回去尾斜杠后的 base URL。
func ValidateLoopbackURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid endpoint url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("endpoint scheme %q is not http/https: %q", u.Scheme, raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("endpoint %q has no host", raw)
	}
	if !isLoopbackHost(u.Hostname()) {
		return "", &LoopbackError{Value: raw}
	}
	return strings.TrimRight(raw, "/"), nil
}

// splitFlagArg 把 "--name=VALUE" / "-name" 拆成 (name, value, hasValue)。
func splitFlagArg(arg string) (string, string, bool) {
	s := strings.TrimLeft(arg, "-")
	if s == arg { // 没有横线前缀，不是 flag
		return "", "", false
	}
	if i := strings.IndexByte(s, '='); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// ValidateListenArgs 黑名单式校验 exec args 里的监听地址：
// 任一 --web.listen-address 值非回环 → *NotLoopbackError；
// 一个都没出现 → *UnverifiableError（fail-closed，见本文件头注释）；
// 全部回环 → nil。
func ValidateListenArgs(args []string) error {
	found := false
	for i := 0; i < len(args); i++ {
		name, val, hasVal := splitFlagArg(args[i])
		if name != listenFlagName {
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				return &UnverifiableError{Detail: fmt.Sprintf("flag %s has no value", listenFlagName)}
			}
			i++
			val = args[i]
		}
		found = true
		if err := checkListenValue(val); err != nil {
			return err
		}
	}
	if !found {
		return &UnverifiableError{Detail: fmt.Sprintf(
			"no --%s in args: default binds of upstream exporters are non-loopback (e.g. :9100); explicit loopbind required",
			listenFlagName)}
	}
	return nil
}

// checkListenValue 校验单个监听地址值（"host:port" / "host" / ":port"）。
func checkListenValue(val string) error {
	v := strings.TrimSpace(val)
	if v == "" {
		return &NotLoopbackError{Value: "(empty)"}
	}
	host, _, err := net.SplitHostPort(v)
	if err != nil {
		// 无端口形态：整串当 host（如 "127.0.0.1"）。
		host = v
	}
	if host == "" {
		return &NotLoopbackError{Value: v}
	}
	if !isLoopbackHost(host) {
		return &NotLoopbackError{Value: v}
	}
	return nil
}

// ExtractListenPorts 提取 args 里所有 --web.listen-address 声明的端口
// （带端口的值才计；用于与实例 port 配置的一致性校验）。
func ExtractListenPorts(args []string) ([]int, error) {
	var ports []int
	for i := 0; i < len(args); i++ {
		name, val, hasVal := splitFlagArg(args[i])
		if name != listenFlagName {
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("flag %s has no value", listenFlagName)
			}
			i++
			val = args[i]
		}
		if _, portStr, err := net.SplitHostPort(strings.TrimSpace(val)); err == nil {
			p, err := parsePort(portStr)
			if err != nil {
				return nil, err
			}
			ports = append(ports, p)
		}
	}
	return ports, nil
}

func parsePort(s string) (int, error) {
	var p int
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid port %q", s)
		}
		p = p*10 + int(c-'0')
		if p > 65535 {
			return 0, fmt.Errorf("port %q out of range", s)
		}
	}
	if len(s) == 0 {
		return 0, fmt.Errorf("empty port")
	}
	return p, nil
}
