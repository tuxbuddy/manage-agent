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
		AgentUUID:    strings.TrimSpace(uuid),
		Hostname:     hostname,
		IP:           ip,
		MAC:          mac,
		OSName:       name,
		OSFamily:     family,
		OSVersionID:  version,
		Arch:         normalizeArch(runtime.GOARCH),
		AgentVersion: agentVersion,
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
