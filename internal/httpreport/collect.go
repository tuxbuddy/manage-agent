package httpreport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
)

var machineIDPaths = []string{
	"/etc/machine-id",
	"/var/lib/dbus/machine-id",
	"/sys/class/dmi/id/product_uuid",
}

// CollectIdentity 采集注册所需的节点身份（Linux 优先，其他平台给出可用的最小值）。
func CollectIdentity(agentVersion string) (Identity, error) {
	hostname, _ := os.Hostname()
	ip, mac := primaryAddress()
	if mac == "" {
		return Identity{}, errors.New("no non-loopback interface with a MAC address")
	}
	uuid, err := readFirstNonEmpty(machineIDPaths...)
	if err != nil {
		// 非 Linux（开发机/容器）没有 machine-id：用 hostname+MAC 派生稳定标识。
		uuid = stableHostID(hostname, mac)
	}
	name, family, version := "unknown", runtime.GOOS, ""
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		name, family, version = parseOSRelease(string(raw))
	}
	return Identity{
		AgentUUID:     strings.TrimSpace(uuid),
		Hostname:      hostname,
		IP:            ip,
		MAC:           mac,
		OSName:        name,
		OSFamily:      family,
		OSVersionID:   version,
		OSKernel:      readKernelRelease(),
		ServerSubType: detectServerSubType(),
		Arch:          normalizeArch(runtime.GOARCH),
		AgentVersion:  agentVersion,
	}, nil
}

// stableHostID 在缺少 machine-id 时派生稳定的节点标识。
func stableHostID(hostname, mac string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(hostname) + "|" + strings.ToLower(strings.TrimSpace(mac))))
	return hex.EncodeToString(sum[:16])
}

// parseOSRelease 解析 /etc/os-release，返回展示名、family 与版本号。
func parseOSRelease(content string) (name, family, version string) {
	fields := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	name = fields["PRETTY_NAME"]
	if name == "" {
		name = fields["NAME"]
	}
	id := strings.ToLower(strings.TrimSpace(fields["ID"]))
	version = fields["VERSION_ID"]
	switch id {
	case "debian", "ubuntu":
		family = "debian"
	case "":
		family = strings.ToLower(strings.TrimSpace(fields["ID_LIKE"]))
		if family == "" {
			family = "unknown"
		}
	default:
		family = id
	}
	if name == "" {
		name = family
	}
	return name, family, version
}

// readKernelRelease 读取内核版本。
// 容器里 /proc/sys/kernel/osrelease 就是宿主内核（等价于 uname -r），
// 因此 agent 以容器形式运行也能上报真实宿主内核，且不需要额外挂载。
func readKernelRelease() string {
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			return v
		}
	}
	// 兜底：/proc/version 形如 "Linux version 6.8.0-134-generic (...) ..."
	if raw, err := os.ReadFile("/proc/version"); err == nil {
		fields := strings.Fields(string(raw))
		for i, field := range fields {
			if field == "version" && i+1 < len(fields) {
				return strings.TrimSpace(fields[i+1])
			}
		}
	}
	return ""
}

// virtualVendorKeywords 是 DMI 里常见的虚拟化厂商/产品标识。
var virtualVendorKeywords = []string{
	"kvm", "qemu", "vmware", "virtualbox", "innotek", "xen", "bochs",
	"parallels", "bhyve", "hyper-v", "microsoft corporation", "openstack",
	"amazon ec2", "google compute", "digitalocean", "alibaba cloud",
	"tencent cloud", "oraclecloud", "hetzner", "scaleway", "cloud",
}

// detectServerSubType 判断设备类型：physical / virtual / unknown。
// 判据按可靠性从高到低：/sys/hypervisor/type → DMI 厂商与产品名 → cpuinfo 的 hypervisor 标志。
// 全部不可读时返回 unknown，宁可不填也不误判成物理机。
func detectServerSubType() string {
	if raw, err := os.ReadFile("/sys/hypervisor/type"); err == nil && strings.TrimSpace(string(raw)) != "" {
		return "virtual"
	}
	product := strings.ToLower(readTrimmedFile("/sys/class/dmi/id/product_name"))
	vendor := strings.ToLower(readTrimmedFile("/sys/class/dmi/id/sys_vendor"))
	if combined := vendor + " " + product; strings.TrimSpace(combined) != "" {
		for _, keyword := range virtualVendorKeywords {
			if strings.Contains(combined, keyword) {
				return "virtual"
			}
		}
	}
	// 客户机 cpuinfo 通常带 hypervisor 标志（KVM / Xen / Hyper-V 客户机）。
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil && strings.Contains(string(raw), "hypervisor") {
		return "virtual"
	}
	if product != "" || vendor != "" {
		return "physical"
	}
	return "unknown"
}

// readTrimmedFile 读取文件并去掉首尾空白，失败返回空串。
func readTrimmedFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func normalizeArch(arch string) string {
	switch arch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i386"
	default:
		return arch
	}
}

// readFirstNonEmpty 依次读取候选文件，返回第一个非空内容。
func readFirstNonEmpty(paths ...string) (string, error) {
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if value := strings.TrimSpace(string(raw)); value != "" {
			return value, nil
		}
	}
	return "", fmt.Errorf("none of %v is readable", paths)
}

// primaryAddress 选第一块 UP、非 loopback 且带 MAC 的网卡地址（IPv4 优先）。
func primaryAddress() (ip, mac string) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		hardware := iface.HardwareAddr.String()
		if hardware == "" {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		var fallback string
		for _, address := range addresses {
			value, _, err := net.ParseCIDR(address.String())
			if err != nil {
				continue
			}
			if value.IsLoopback() || value.IsLinkLocalUnicast() {
				continue
			}
			if value.To4() != nil {
				return value.String(), hardware
			}
			if fallback == "" {
				fallback = value.String()
			}
		}
		if fallback != "" {
			return fallback, hardware
		}
	}
	return "", ""
}
