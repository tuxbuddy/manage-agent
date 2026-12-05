// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package fingerprint 负责在 agent 首次注册时探测本机"身份指纹"：
// 从本机网卡列表中按 "PreferIface → RFC1918/CGNAT 内网优先 → 任意 UP 网卡
// 兜底" 的瀑布式优先级挑一张网卡，并从同一张网卡上取出 (IPv4, MAC)；
// 额外从同卡上按 "ULA 优先 → GUA 兜底" 附带抽取一个合法的 IPv6 地址
// （best-effort，没有不视为失败）。
//
// 选卡算法以纯函数 chooseInterface 形式暴露，方便单元测试注入模拟网卡列表，
// 与真实 net.Interfaces() 解耦；Detect 作为对外入口组合默认数据源。
//
// 本包仅依赖 Go 标准库 net，不引入 CGO 或 build tag。
package fingerprint

import (
	"errors"
	"fmt"
	"net"

	"go.uber.org/zap"
)

// Fingerprint 是探测结果的聚合体。IP/MAC/Iface 三者在 Detect 成功返回时
// 必定成对来自同一张网卡；IPv6 为 best-effort 字段，若同卡无合法 v6 则为
// 空串，此时 Detect 依然返回 nil error。
type Fingerprint struct {
	IP    string // IPv4 十进制点分形式，例如 "192.168.1.5"
	IPv6  string // IPv6 规范文本（net.IP.String）；无合法 v6 时为 ""
	MAC   string // 小写冒号分隔 6 字节十六进制，例如 "aa:bb:cc:dd:ee:ff"
	Iface string // 选中的网卡名，仅用于日志观测
}

// Options 控制探测行为。所有字段均可选。
type Options struct {
	// PreferIface 非空时优先选中该名称的网卡；若该网卡不存在、处于 DOWN、
	// 无 IPv4 或 MAC 非法，则回退到默认瀑布式选择。
	PreferIface string

	// Logger 用于兜底场景（走到公网 IP 优先级时）打 WARN 日志；为 nil 时
	// 退回到 zap 全局 logger。
	Logger *zap.Logger
}

// netIface 是 net.Interface + Addrs 的聚合，包级内部使用，方便把
// chooseInterface 做成纯函数以便单元测试注入。
type netIface struct {
	Name  string
	Flags net.Flags
	HW    net.HardwareAddr
	Addrs []net.Addr
}

// ifaceLister 抽象"读取本机网卡"这一副作用，测试时可替换为 mock。
type ifaceLister func() ([]netIface, error)

// defaultLister 在生产环境下使用 net.Interfaces() 枚举真实网卡。
// 暴露为包级变量以便在不方便替换 Detect 参数的场景下临时注入（如 Detect
// 的 smoke test）。
var defaultLister ifaceLister = realLister

// realLister 调用 net.Interfaces() 并对每张网卡取 Addrs，组装成 netIface
// 列表。任一环节出错则整体失败。
func realLister() ([]netIface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	result := make([]netIface, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			// 单张网卡取地址失败不应导致整体失败：这在 bridge/tap 这类
			// 特殊设备上偶有发生。跳过即可，记录到 Addrs 为空列表让后续
			// 过滤逻辑自然淘汰。
			addrs = nil
		}
		result = append(result, netIface{
			Name:  iface.Name,
			Flags: iface.Flags,
			HW:    iface.HardwareAddr,
			Addrs: addrs,
		})
	}
	return result, nil
}

// -----------------------------------------------------------------------------
// 基础工具函数
// -----------------------------------------------------------------------------

// privateNets 是被视为 "内网" 的 IPv4 CIDR 列表。
var privateNets = mustParseCIDRs(
	"10.0.0.0/8",
	"100.64.0.0/10",
	"172.16.0.0/12",
	"192.168.0.0/16",
)

// excludedV6Nets 是任何情况下都不参与 IPv6 抽取的"排除集"。
var excludedV6Nets = mustParseCIDRs(
	"::1/128",       // 回环
	"::/128",        // 未指定
	"fe80::/10",     // 链路本地
	"::ffff:0:0/96", // IPv4-mapped
	"::/96",         // IPv4-compatible（已废弃）
	"ff00::/8",      // 多播
)

// ulaV6Net 是 IPv6 Unique Local Address 范围。
var ulaV6Net = mustParseCIDR("fc00::/7")

// mustParseCIDR 在包初始化阶段把 CIDR 字面量解析为 *net.IPNet，解析失败
// 会 panic —— 这些常量都是代码里写死的，失败说明源码本身有 bug。
func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(fmt.Sprintf("fingerprint: bad CIDR literal %q: %v", s, err))
	}
	return n
}

// mustParseCIDRs 批量解析 CIDR 字面量。
func mustParseCIDRs(ss ...string) []*net.IPNet {
	result := make([]*net.IPNet, 0, len(ss))
	for _, s := range ss {
		result = append(result, mustParseCIDR(s))
	}
	return result
}

// isValidMAC 判定 MAC 地址是否可用作身份指纹。等价 tmgr 的
// IS_UN_VALID_MAC_ADDR：
//   - 长度必须为 6 字节（排除 IPoIB 等 20 字节 EUI-64 接口）；
//   - 不能全零（loopback、桥接口典型情况）；
//   - 不能全 0xff（广播地址，理论不应出现在接口硬件地址里）。
//
// 有意不过滤多播位 hw[0] & 0x01：容器环境下 veth pair 的 MAC 确实可能命中，
// 但仍是 asset-manager 白名单侧可登记的合法值。
func isValidMAC(hw net.HardwareAddr) bool {
	if len(hw) != 6 {
		return false
	}
	allZero, allFF := true, true
	for _, b := range hw {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF
}

// firstIPv4 从一张网卡的 Addrs 列表里取出第一个非回环 IPv4 地址。
// 返回的 net.IP 均为 4 字节形式（To4 归一化），便于后续 CIDR 判定。
func firstIPv4(addrs []net.Addr) (net.IP, bool) {
	for _, a := range addrs {
		ip := ipFromAddr(a)
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil {
			continue // 不是 IPv4，跳过
		}
		if v4.IsLoopback() {
			continue
		}
		return v4, true
	}
	return nil, false
}

// ipFromAddr 把 net.Addr（*net.IPNet 或 *net.IPAddr）归一化为 net.IP。
func ipFromAddr(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

// isPrivateIPv4 判定 IPv4 是否落在 "内网" 清单里。
func isPrivateIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	for _, n := range privateNets {
		if n.Contains(v4) {
			return true
		}
	}
	return false
}

// isExcludedIPv6 判定 IPv6 是否命中任一"排除集"（回环/未指定/链路本地/
// IPv4-mapped/IPv4-compatible/多播）。
func isExcludedIPv6(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// 只判 IPv6：长度必须是 16 字节，且不是 IPv4-in-IPv6（后者由排除集覆盖）。
	if ip.To4() != nil {
		// 4 字节形式直接就不是 v6；但我们仍把它当作"要排除"。
		return true
	}
	for _, n := range excludedV6Nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isULAv6 判定 IPv6 是否落在 fc00::/7 Unique Local Address 范围。
func isULAv6(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ulaV6Net.Contains(ip)
}

// pickIPv6 从一张网卡的 Addrs 列表里按 "ULA 优先 → GUA 兜底 → 均无返回
// 空串" 的瀑布抽取一个合法 IPv6 地址。
//
// 无论优先级 A 还是 B，isExcludedIPv6 命中的地址一律不纳入候选。
func pickIPv6(addrs []net.Addr) string {
	var firstGUA net.IP
	for _, a := range addrs {
		ip := ipFromAddr(a)
		if ip == nil {
			continue
		}
		// 必须是真正的 IPv6（16 字节且不是 IPv4-mapped/compatible）。
		if ip.To4() != nil {
			continue
		}
		if isExcludedIPv6(ip) {
			continue
		}
		if isULAv6(ip) {
			return ip.String() // ULA 命中即回，优先级最高
		}
		if firstGUA == nil {
			firstGUA = ip // 记录第一个 GUA，供 ULA 缺席时兜底
		}
	}
	if firstGUA != nil {
		return firstGUA.String()
	}
	return ""
}

// -----------------------------------------------------------------------------
// 选卡核心：chooseInterface
// -----------------------------------------------------------------------------

// ErrNoSuitableInterface 在没有任何候选网卡满足基本条件时返回。
// 错误文案里带上候选网卡数与 PreferIface，方便运维直接从日志定位问题。
var ErrNoSuitableInterface = errors.New("fingerprint: no suitable interface found")

// chooseInterface 是纯函数版选卡算法：从一组候选网卡里按瀑布优先级挑一张，
// 并从选中的那张上拼出 Fingerprint。不依赖任何全局状态与真实系统调用。
//
// 选卡主键为 (IPv4, MAC)，IPv6 不参与选卡；选中网卡后再从同卡附带抽取 v6。
func chooseInterface(ifaces []netIface, opts Options) (Fingerprint, error) {
	logger := opts.Logger
	if logger == nil {
		logger = zap.L()
	}

	// 优先级 0：PreferIface 精确命中。
	if opts.PreferIface != "" {
		for _, iface := range ifaces {
			if iface.Name != opts.PreferIface {
				continue
			}
			if fp, ok := buildFingerprint(iface, requireIPv4Any); ok {
				return fp, nil
			}
			// PreferIface 存在但不满足（DOWN / 无 IPv4 / MAC 非法）：
			// 不直接报错，回退到默认瀑布，保持"偏好只是建议"的语义。
			break
		}
	}

	// 优先级 A：内网 IPv4 网卡。
	for _, iface := range ifaces {
		if fp, ok := buildFingerprint(iface, requireIPv4Private); ok {
			return fp, nil
		}
	}

	// 优先级 B：任意非回环 IPv4 的 UP 网卡（兜底 + WARN 提示）。
	for _, iface := range ifaces {
		if fp, ok := buildFingerprint(iface, requireIPv4Any); ok {
			logger.Warn("fingerprint fell back to non-private IPv4; verify asset-manager whitelist",
				zap.String("iface", fp.Iface),
				zap.String("ip", fp.IP),
				zap.String("mac", fp.MAC))
			return fp, nil
		}
	}

	return Fingerprint{}, fmt.Errorf("%w (prefer_iface=%q, candidates=%d)",
		ErrNoSuitableInterface, opts.PreferIface, len(ifaces))
}

// ipv4Acceptor 定义一张网卡上的 IPv4 是否可接受的判定。
type ipv4Acceptor func(ip net.IP) bool

// requireIPv4Private 仅接受 RFC1918/CGNAT 内的 IPv4。
func requireIPv4Private(ip net.IP) bool { return isPrivateIPv4(ip) }

// requireIPv4Any 接受任意非回环 IPv4（兜底用）。
func requireIPv4Any(ip net.IP) bool { return true }

// buildFingerprint 尝试把一张候选网卡拼成 Fingerprint。
// 返回 (fp, false) 表示该网卡被过滤（DOWN / loopback / MAC 非法 /
// 无符合 accept 条件的 IPv4）；返回 (fp, true) 表示成功。
func buildFingerprint(iface netIface, accept ipv4Acceptor) (Fingerprint, bool) {
	if iface.Flags&net.FlagUp == 0 {
		return Fingerprint{}, false
	}
	if iface.Flags&net.FlagLoopback != 0 {
		return Fingerprint{}, false
	}
	if !isValidMAC(iface.HW) {
		return Fingerprint{}, false
	}
	ip, ok := firstIPv4(iface.Addrs)
	if !ok {
		return Fingerprint{}, false
	}
	if !accept(ip) {
		return Fingerprint{}, false
	}
	return Fingerprint{
		IP:    ip.String(),
		IPv6:  pickIPv6(iface.Addrs),
		MAC:   iface.HW.String(),
		Iface: iface.Name,
	}, true
}

// -----------------------------------------------------------------------------
// 对外入口：Detect
// -----------------------------------------------------------------------------

// Detect 从本机枚举网卡并按设计的瀑布式优先级选出一对 (IPv4, MAC)，
// 同时在同张网卡上附带抽一个合法 IPv6。失败时返回非 nil error，
// 调用方（main.go）应以 Fatal 方式退出，而不是用桩值继续走注册。
func Detect(opts Options) (Fingerprint, error) {
	ifaces, err := defaultLister()
	if err != nil {
		return Fingerprint{}, err
	}
	return chooseInterface(ifaces, opts)
}

// DetectByIP 根据 TCP 连接的本机 IP 反查网卡取指纹，
// 保证上报的 IP/MAC 与实际通信地址一致。
// localIP 为空或在本机网卡上找不到时回退到 Detect。
func DetectByIP(localIP string, opts Options) (Fingerprint, error) {
	if localIP == "" {
		return Detect(opts)
	}
	target := net.ParseIP(localIP)
	if target == nil {
		return Detect(opts)
	}

	ifaces, err := defaultLister()
	if err != nil {
		return Fingerprint{}, err
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || !isValidMAC(iface.HW) {
			continue
		}
		for _, a := range iface.Addrs {
			if ip := ipFromAddr(a); ip != nil && ip.Equal(target) {
				return Fingerprint{
					IP:    localIP,
					IPv6:  pickIPv6(iface.Addrs),
					MAC:   iface.HW.String(),
					Iface: iface.Name,
				}, nil
			}
		}
	}

	// 未找到（NAT 等场景），回退到瀑布式选卡。
	logger := opts.Logger
	if logger == nil {
		logger = zap.L()
	}
	logger.Warn("local IP not found on any interface, falling back to default detection",
		zap.String("local_ip", localIP))
	return chooseInterface(ifaces, opts)
}
