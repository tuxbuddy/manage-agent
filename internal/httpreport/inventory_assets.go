package httpreport

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// 主机资产采集（用户 / 网卡 / 磁盘 / PCI）。
//
// 原版控制台主机详情有这四块页签，新版一直缺，是因为 agent 的清单上报只有
// 软件包 / 补丁 / 插件 / 内核参数四类，这四类资产从来没采过。这里用标准库补齐，
// 不额外引入依赖：用户读 /etc/passwd + /etc/group（最后登录尽力而为），网卡走 netlink，
// 磁盘读 /proc/mounts + statfs，PCI 调 lspci（没有就返回空）。
// 采集失败一律降级为「空列表」，绝不因为缺 lspci / 缺 lastlog 让整份清单上报失败。

// maxInventoryMounts 限制挂载点条数：容器与 k8s 节点上 /proc/mounts 可能有上千条，
// 全量上报既没意义也会撑大载荷（原版同样只展示常见挂载点）。
const maxInventoryMounts = 100

// collectUsers 采集本机账号：名称 / UID / GID / 主组名 / 家目录 / shell / 最近登录。
func collectUsers() []InventoryUser {
	groupByGID := readGroupNames()
	lastLogin := readLastLogin()
	return parsePasswd(readLines("/etc/passwd"), groupByGID, lastLogin)
}

// parsePasswd 把 /etc/passwd 的行解析成账号列表，并补上主组名与最近登录。
func parsePasswd(lines []string, groupByGID, lastLogin map[string]string) []InventoryUser {
	out := make([]InventoryUser, 0, 32)
	for _, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) < 7 || strings.TrimSpace(fields[0]) == "" {
			continue
		}
		out = append(out, InventoryUser{
			Name:      fields[0],
			UID:       fields[2],
			GID:       fields[3],
			Group:     groupByGID[fields[3]],
			Home:      fields[5],
			Shell:     fields[6],
			LastLogin: lastLogin[fields[0]],
		})
	}
	return out
}

// readGroupNames 返回 GID -> 组名；/etc/group 缺失时返回空映射。
func readGroupNames() map[string]string {
	names := make(map[string]string, 32)
	for _, line := range readLines("/etc/group") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		names[fields[2]] = fields[0]
	}
	return names
}

// readLastLogin 解析 lastlog / lastlog2 输出，返回 用户名 -> 最近登录描述。
// 两个命令都可能不存在（Ubuntu 26.04 起 lastlog 被 lastlog2 取代，且 lastlog2 是可选包），
// 都失败时返回空映射，界面上表现为「未知」，不影响其它字段。
func readLastLogin() map[string]string {
	var output string
	for _, cmd := range []string{"lastlog", "lastlog2"} {
		if _, err := exec.LookPath(cmd); err != nil {
			continue
		}
		raw, err := exec.Command(cmd).Output()
		if err != nil {
			continue
		}
		output = string(raw)
		break
	}
	result := make(map[string]string, 32)
	if strings.TrimSpace(output) == "" {
		return result
	}
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(strings.ToLower(trimmed), "username") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		rest := strings.Join(fields[1:], " ")
		if strings.Contains(rest, "Never logged in") || strings.Contains(rest, "从未登录") {
			result[fields[0]] = "从未登录"
			continue
		}
		result[fields[0]] = rest
	}
	return result
}

// collectNICs 采集网卡：名称 / MAC / MTU / 状态 / IP 列表（IPv4 在前）。
func collectNICs() []InventoryNIC {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]InventoryNIC, 0, len(ifaces))
	for _, iface := range ifaces {
		state := "down"
		if iface.Flags&net.FlagUp != 0 {
			state = "up"
		}
		var ipv4s, ipv6s []string
		if addrs, addrsErr := iface.Addrs(); addrsErr == nil {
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
		}
		out = append(out, InventoryNIC{
			Name:  iface.Name,
			MAC:   iface.HardwareAddr.String(),
			MTU:   iface.MTU,
			State: state,
			IPs:   strings.Join(append(ipv4s, ipv6s...), ","),
		})
	}
	return out
}

// collectDisks 采集挂载点：设备 / 挂载点 / 文件系统 / 总量 / 已用 / 可用（字节）。
// 与 sysinfo-collector 的 disk 采集保持一致：statfs 失败或 blocks 为 0 的伪文件系统跳过。
func collectDisks() []InventoryDisk {
	file, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer file.Close()
	out := make([]InventoryDisk, 0, 32)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		device, mountPoint, filesystem := fields[0], fields[1], fields[2]
		var stat syscall.Statfs_t
		if err := syscall.Statfs(mountPoint, &stat); err != nil || stat.Blocks == 0 {
			continue
		}
		blockSize := uint64(stat.Bsize)
		total := stat.Blocks * blockSize
		avail := stat.Bavail * blockSize
		out = append(out, InventoryDisk{
			Device:     device,
			MountPoint: mountPoint,
			Filesystem: filesystem,
			TotalBytes: total,
			AvailBytes: avail,
			UsedBytes:  total - avail,
		})
		if len(out) >= maxInventoryMounts {
			break
		}
	}
	return out
}

// collectPCI 调用 lspci 采集 PCI 设备：槽位 / 设备类型 / 厂商描述。
// 极简镜像通常不带 pciutils，取不到就返回空。
func collectPCI() []InventoryPCIDevice {
	if _, err := exec.LookPath("lspci"); err != nil {
		return nil
	}
	out, err := exec.Command("lspci").Output()
	if err != nil {
		return nil
	}
	devices := make([]InventoryPCIDevice, 0, 32)
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, ": ", 2)
		if len(parts) < 2 {
			continue
		}
		head := strings.Fields(parts[0])
		if len(head) < 2 {
			continue
		}
		devices = append(devices, InventoryPCIDevice{
			Slot:   head[0],
			Type:   strings.Join(head[1:], " "),
			Vendor: strings.TrimSpace(parts[1]),
		})
	}
	return devices
}

// readLines 读取文本文件并按行返回（跳过空行）；读取失败返回 nil。
func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
