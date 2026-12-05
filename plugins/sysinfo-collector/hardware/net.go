package hardware

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// getNet 枚举 /sys/class/net/ 下的所有网口并采集其 MAC、IP、
// 收发字节/报文/丢包等计数器。
func getNet() *pb.MetricGroup {
	base := "/sys/class/net/"
	dirs, err := os.ReadDir(base)
	if err != nil {
		return &pb.MetricGroup{}
	}
	var metrics []*pb.Metric
	count := 0
	//先读完eth|bond|tunl|ip6tnl这四开头的
	for _, dir := range dirs {
		name := dir.Name()
		metric := readNetInfo(base, name)
		metrics = append(metrics, &metric)
		count++
	}

	return &pb.MetricGroup{
		Name:    "net",
		Metrics: metrics,
	}
}

// readOneLine 读取文件的首行并去除首尾空白，常用于读取 sysfs 单行值。
// 读取失败时返回空字符串。
func readOneLine(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	rd := bufio.NewReader(f)
	line, _, err := rd.ReadLine()
	if err != nil && err != io.EOF {
		return ""
	}
	return strings.TrimSpace(string(line))
}

// readUint64 将 readOneLine 读出的一行文本解析为 uint64，解析失败返回 0。
func readUint64(path string) uint64 {
	v := readOneLine(path)
	n, _ := strconv.ParseUint(v, 10, 64)
	return n
}

// getIfaceIPs 获取本机所有ip地址
// 优先用 ip 命令，保持既有的采集格式；系统没有 iproute2 时（Debian 系的极简安装可能不带）
// 回退到标准库的 netlink 实现。
func getIfaceIPs(iface string) []string {
	var ips []string
	f, err := os.Open(filepath.Join("/sys/class/net", iface, "address"))
	if err != nil {
		return ips
	}
	defer f.Close()

	if _, err := exec.LookPath("ip"); err != nil {
		return getIfaceIPsNetlink(iface)
	}

	// IPv4
	out4, _ := exec.Command("ip", "-o", "-f", "inet", "addr", "show", iface).CombinedOutput()
	for _, line := range strings.Split(string(out4), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && strings.Contains(fields[3], "/") {
			ips = append(ips, fields[3])
		}
	}
	// IPv6
	out6, _ := exec.Command("ip", "-o", "-f", "inet6", "addr", "show", iface).CombinedOutput()
	for _, line := range strings.Split(string(out6), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && strings.Contains(fields[3], "/") {
			ips = append(ips, fields[3])
		}
	}
	return ips
}

// getIfaceIPsNetlink 通过 netlink 列出网卡的 IPv4 / IPv6 地址（CIDR 形式），
// 与 ip 命令的输出顺序一致：IPv4 在前，IPv6 在后。
func getIfaceIPsNetlink(iface string) []string {
	netIface, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	addrs, err := netIface.Addrs()
	if err != nil {
		return nil
	}
	var ipv4s, ipv6s []string
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ipNet.IP.To4() != nil {
			ipv4s = append(ipv4s, ipNet.String())
		} else {
			ipv6s = append(ipv6s, ipNet.String())
		}
	}
	return append(ipv4s, ipv6s...)
}

// readNetInfo 读取指定网口在 sysfs 下的 MAC、计数器以及网口的 IPv4/IPv6 地址，
// 拼装为一个 Metric 返回。
func readNetInfo(base, name string) pb.Metric {
	mac := readOneLine(filepath.Join(base, name, "address"))
	ips := getIfaceIPs(name)
	// 统计计数器
	rxBytes := readUint64(filepath.Join(base, name, "statistics", "rx_bytes"))
	txBytes := readUint64(filepath.Join(base, name, "statistics", "tx_bytes"))
	rxPackets := readUint64(filepath.Join(base, name, "statistics", "rx_packets"))
	txPackets := readUint64(filepath.Join(base, name, "statistics", "tx_packets"))
	rxDrops := readUint64(filepath.Join(base, name, "statistics", "rx_dropped"))
	txDrops := readUint64(filepath.Join(base, name, "statistics", "tx_dropped"))

	// 局部变量以便取址（&name在range中是复用变量，需要局部复制）
	localName := name
	return pb.Metric{
		Name:     "net_device",
		StrValue: &localName,
		Tags: map[string]string{
			"mac":         mac,
			"ip":          strings.Join(ips, ","),
			"rcv_bytes":   strconv.FormatUint(rxBytes, 10),
			"snd_bytes":   strconv.FormatUint(txBytes, 10),
			"rcv_packets": strconv.FormatUint(rxPackets, 10),
			"snd_packets": strconv.FormatUint(txPackets, 10),
			"rcv_drops":   strconv.FormatUint(rxDrops, 10),
			"snd_drops":   strconv.FormatUint(txDrops, 10),
		},
	}
}
