package httpreport

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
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

// ignoredFilesystems 是伪文件系统与容器运行时噪音：宿主机 /proc/1/mounts 里有成百上千条
// containerd 的 overlay 与 tmpfs（每个 Pod 一套），全量上报既命中条数上限，也把真正的
// 数据盘挤出视野。这里只保留能衡量容量的真实块设备挂载。
var ignoredFilesystems = map[string]bool{
	"overlay": true, "tmpfs": true, "devtmpfs": true, "proc": true, "sysfs": true,
	"cgroup": true, "cgroup2": true, "devpts": true, "mqueue": true, "hugetlbfs": true,
	"debugfs": true, "securityfs": true, "pstore": true, "bpf": true, "tracefs": true,
	"configfs": true, "fusectl": true, "nsfs": true, "autofs": true, "ramfs": true,
	"binfmt_misc": true, "rpc_pipefs": true, "squashfs": true, "fuse.lxcfs": true,
	"efivarfs": true,
}

// ignoredMountPrefixes 是 k3s / containerd 自身的工作目录挂载（含每个 Pod 的卷）。
var ignoredMountPrefixes = []string{
	"/var/lib/k3s/", "/run/k3s/", "/var/lib/containerd/",
	// kubelet 把每个 Pod 的卷/配置文件 bind 到这些目录，宿主机上能看到十几个挂载点，
	// 但它们量到的都是同一个根盘（/dev/mapper/...），既重复又盖住真实数据盘。
	"/var/lib/kubelet/", "/var/lib/rancher/", "/var/lib/docker/", "/snap/", "/var/snap/",
}

// shouldSkipMount 判断某条挂载是否应从磁盘资产里剔除。
func shouldSkipMount(mountPoint, filesystem string) bool {
	if ignoredFilesystems[strings.ToLower(filesystem)] {
		return true
	}
	for _, prefix := range ignoredMountPrefixes {
		if strings.HasPrefix(mountPoint, prefix) {
			return true
		}
	}
	return false
}

// hostRootEnv 指定宿主机根目录前缀（k8s 部署时 DaemonSet 把宿主 / 挂到 /host，并设此变量）。
//
// 为什么需要它：agent 以 DaemonSet 形式运行在 Pod 里，直接读 /etc/passwd 读到的是镜像
// 自己的账号（alpine 的 27 个系统账号、shell 全是 /bin/ash），读 /proc/mounts 读到的是
// 容器的 overlay 根；只有加前缀拿到宿主文件，控制台看到的才是这台机器的真实资产。
// 裸机 systemd 部署不设该变量，行为与以前一致。
func hostRootEnv() string {
	return strings.TrimSpace(os.Getenv("OCM_HOST_ROOT"))
}

// hostPath 把容器内路径映射到宿主根下的同名路径。
func hostPath(parts ...string) string {
	return filepath.Join(append([]string{hostRootEnv()}, parts...)...)
}

// hostMountsPath 返回宿主机的挂载表路径。
//
// /proc/mounts 是 /proc/self/mounts 的软链，无论通过哪个路径打开，反映的都是「读取进程」
// 所在挂载命名空间的挂载表——所以 /host/proc/mounts 拿到的仍是容器的。DaemonSet 已开
// hostPID，宿主 init 在容器内是 PID 1，/proc/1/mounts 才是宿主的挂载表。
func hostMountsPath() string {
	if hostRootEnv() == "" {
		return "/proc/mounts"
	}
	return "/proc/1/mounts"
}

// collectUsers 采集本机账号：名称 / UID / GID / 主组名 / 家目录 / shell / 最近登录。
func collectUsers() []InventoryUser {
	groupByGID := readGroupNames()
	lastLogin := readLastLogin()
	users := parsePasswd(readLines(hostPath("etc", "passwd")), groupByGID, lastLogin)
	// 镜像里没有 lastlog 命令时（43 的 alpine 镜像就没有），改读宿主 lastlog 二进制库。
	// 两处来源都拿不到时留空，界面显示「未知」，不编造登录时间。
	if hostRootEnv() != "" {
		byUID, ok := readHostLastlog()
		if ok {
			for i := range users {
				if users[i].LastLogin != "" {
					continue
				}
				// lastlog 库读到了但该 UID 没有记录 → 从未登录过（不是「未知」）。
				if text, found := byUID[users[i].UID]; found {
					users[i].LastLogin = text
				} else {
					users[i].LastLogin = neverLoggedIn
				}
			}
		}
	}
	return users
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
	for _, line := range readLines(hostPath("etc", "group")) {
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		names[fields[2]] = fields[0]
	}
	return names
}

// neverLoggedIn 表示宿主机 lastlog 里没有该账号的登录记录。
const neverLoggedIn = "从未登录"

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
	file, err := os.Open(hostMountsPath())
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
		if shouldSkipMount(mountPoint, filesystem) {
			continue
		}
		// 容量要 statfs 宿主机上的同一路径（/host/var 等），否则量到的是容器 overlay。
		var stat syscall.Statfs_t
		if err := syscall.Statfs(hostPath(mountPoint), &stat); err != nil || stat.Blocks == 0 {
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

// collectPCI 采集 PCI 设备：槽位 / 设备类型 / 厂商。
// 优先用 lspci（输出人类可读的设备名）；镜像里没装 pciutils 时退化为读 sysfs
// （/host/sys/bus/pci/devices），给出类别名与 厂商:设备 ID，而不是直接返回空。
func collectPCI() []InventoryPCIDevice {
	if _, err := exec.LookPath("lspci"); err != nil {
		return collectPCIFromSysfs()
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

// pciClassNames 把 sysfs 的 class 高字节映射成与 lspci 相近的类别名（只列常见类）。
var pciClassNames = map[string]string{
	"01": "Mass storage controller",
	"02": "Network controller",
	"03": "Display controller",
	"04": "Multimedia controller",
	"05": "Memory controller",
	"06": "Bridge",
	"07": "Communication controller",
	"08": "System peripheral",
	"09": "Input device controller",
	"0b": "Processor",
	"0c": "Serial bus controller",
	"0d": "Wireless controller",
	"11": "Encryption controller",
	"12": "Signal processing controller",
}

// pciVendorNames 只覆盖常见厂商；其余原样显示 16 进制 ID，比编造名称诚实。
var pciVendorNames = map[string]string{
	"0x8086": "Intel", "0x10de": "NVIDIA", "0x1002": "AMD/ATI", "0x1022": "AMD",
	"0x1af4": "Red Hat (virtio)", "0x1b36": "Red Hat (QEMU)", "0x15ad": "VMware",
	"0x1d0f": "Amazon", "0x14e4": "Broadcom", "0x1a03": "ASPEED",
}

// collectPCIFromSysfs 在缺少 lspci 时读宿主 sysfs 枚举 PCI 设备。
// 只能拿到类别码与 厂商:设备 ID，没有设备型号名——这是 sysfs 的信息上限，
// 比「整块 PCI 面板空白」更有用，也不编造型号。
func collectPCIFromSysfs() []InventoryPCIDevice {
	base := hostPath("sys", "bus", "pci", "devices")
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	out := make([]InventoryPCIDevice, 0, len(entries))
	for _, entry := range entries {
		slot := entry.Name()
		dir := filepath.Join(base, slot)
		vendor := strings.TrimSpace(readOneLineFile(filepath.Join(dir, "vendor")))
		device := strings.TrimSpace(readOneLineFile(filepath.Join(dir, "device")))
		class := strings.TrimSpace(readOneLineFile(filepath.Join(dir, "class")))
		typeName := "Unknown device"
		if len(class) >= 4 {
			if name, ok := pciClassNames[strings.ToLower(class[2:4])]; ok {
				typeName = name
			}
		}
		vendorName := pciVendorNames[strings.ToLower(vendor)]
		if vendorName == "" {
			vendorName = vendor
		}
		// lspci 的槽位形如 00:00.0，sysfs 目录名多了 4 位 PCI 域前缀 0000:。
		displaySlot := slot
		if idx := strings.Index(slot, ":"); idx == 4 {
			displaySlot = slot[5:]
		}
		out = append(out, InventoryPCIDevice{
			Slot: displaySlot,
			Type: typeName,
			Vendor: fmt.Sprintf("%s [%s:%s]", vendorName,
				strings.TrimPrefix(vendor, "0x"), strings.TrimPrefix(device, "0x")),
		})
	}
	return out
}

// readOneLineFile 读取单行文本文件（sysfs 属性都是单行），失败返回空串。
func readOneLineFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// lastlog 记录长度：64 位 glibc 为 int64 时间 + line[32] + host[256] = 296 字节；
// 32 位系统 time_t 是 4 字节，记录为 292 字节。文件按 UID 索引，是稀疏文件。
const (
	lastlogRecordSize64 = 296
	lastlogRecordSize32 = 292
)

// readHostLastlog 解析宿主 /var/log/lastlog，返回 UID -> 最近登录描述。
// 读不到或格式对不上时返回空映射（界面显示「未知」）。
func readHostLastlog() (map[string]string, bool) {
	data, err := os.ReadFile(hostPath("var", "log", "lastlog"))
	if err != nil || len(data) == 0 {
		return nil, false
	}
	recordSize := lastlogRecordSize64
	// 用文件长度对齐推断记录长度：只有 UID 0 登录过时文件正好 1 条记录。
	if len(data)%lastlogRecordSize64 != 0 && len(data)%lastlogRecordSize32 == 0 {
		recordSize = lastlogRecordSize32
	}
	loc, suffix := hostLocation()
	return parseLastlogAt(data, recordSize, loc, suffix), true
}

// parseLastlog 把 lastlog 二进制库解析成 UID -> 「终端 来源 时间」。
// 时间为 0 的记录表示从未登录（sparse 空洞与全零记录都是这个语义）。
func parseLastlogAt(data []byte, recordSize int, loc *time.Location, suffix string) map[string]string {
	out := make(map[string]string, 32)
	if recordSize != lastlogRecordSize64 && recordSize != lastlogRecordSize32 {
		return out
	}
	lineSize, hostSize := 32, 256
	timeSize := recordSize - lineSize - hostSize
	for offset := 0; offset+recordSize <= len(data); offset += recordSize {
		record := data[offset : offset+recordSize]
		var seconds int64
		if timeSize == 8 {
			seconds = int64(binary.LittleEndian.Uint64(record[:8]))
		} else {
			seconds = int64(int32(binary.LittleEndian.Uint32(record[:4])))
		}
		uid := strconv.Itoa(offset / recordSize)
		if seconds <= 0 {
			out[uid] = neverLoggedIn
			continue
		}
		line := trimCString(record[timeSize : timeSize+lineSize])
		host := trimCString(record[timeSize+lineSize:])
		// 用宿主时区格式化：容器里是 UTC，直接用 time.Local 会和页面上其它时间（浏览器本地时区）
		// 差出整整一个时区，运维对不上账。
		stamp := time.Unix(seconds, 0).In(loc).Format("2006-01-02 15:04") + suffix
		switch {
		case line != "" && host != "":
			out[uid] = line + " " + host + " " + stamp
		case line != "":
			out[uid] = line + " " + stamp
		case host != "":
			out[uid] = host + " " + stamp
		default:
			out[uid] = stamp
		}
	}
	return out
}

// trimCString 截断 C 字符串（到第一个 NUL）并去掉首尾空白。
func trimCString(raw []byte) string {
	if idx := bytes.IndexByte(raw, 0); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(string(raw))
}

// hostLocation 返回宿主时区与需要追加的说明后缀。
// 优先读 /etc/timezone（Debian/Ubuntu 的文本文件），取不到就用 /etc/localtime 的 TZif 数据；
// 都取不到时退回 UTC，并在时间后标注 UTC，避免把 UTC 当成当地时间。
func hostLocation() (*time.Location, string) {
	if data, err := os.ReadFile(hostPath("etc", "timezone")); err == nil {
		name := strings.TrimSpace(string(data))
		if name != "" {
			// alpine 镜像默认不含 /usr/share/zoneinfo，靠二进制里嵌入的 tzdata
			// （见 inventory_assets_tz.go 的 blank import）加载。
			if loc, loadErr := time.LoadLocation(name); loadErr == nil {
				return loc, ""
			}
			// 嵌入库也没有时，直接读宿主自己的 zoneinfo 文件。
			if data, readErr := os.ReadFile(hostPath("usr", "share", "zoneinfo", name)); readErr == nil {
				if loc, parseErr := time.LoadLocationFromTZData(name, data); parseErr == nil {
					return loc, ""
				}
			}
		}
	}
	if data, err := os.ReadFile(hostPath("etc", "localtime")); err == nil && len(data) > 0 {
		if loc, loadErr := time.LoadLocationFromTZData("host", data); loadErr == nil {
			return loc, ""
		}
	}
	return time.UTC, " UTC"
}
