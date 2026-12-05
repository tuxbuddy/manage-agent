package main

import (
	"os"
	"strconv"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/go-ini/ini"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/osinfo"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// SystemReleasePath 存放发行版名称的文件路径（如 CentOS/TencentOS 会提供）。
const SystemReleasePath = "/etc/system-release"

// OsReleasePath 存放系统发行版详细信息的 ini 格式文件路径。
const OsReleasePath = "/etc/os-release"

// GetBaseInfo 获取系统基础信息，包括OS版本、内核版本、架构等。
// info 是调用方已探测好的操作系统信息。
func GetBaseInfo(info osinfo.Info) *pb.MetricGroup {
	// 读取system-release和os-release文件，后续repo还有os-name依赖于该文件
	// os_name 优先取 system-release（RHEL 系的展示名，服务端按该格式识别发行版）；
	// Ubuntu / Debian 没有该文件，改用 os-release 的 PRETTY_NAME（如 "Ubuntu 24.04.5 LTS"）
	osName := info.PrettyName
	if utils.IsFileExist(SystemReleasePath) {
		if ok, content, _ := readFileWithDefaultRet(SystemReleasePath, ""); ok && content != "" {
			osName = content
		}
	}
	versionId := info.VersionID

	var metrics []*pb.Metric
	// 获取系统架构
	_, arch := utils.RunCmd("arch")

	metrics = append(metrics, &pb.Metric{
		Name:     "os_name",
		StrValue: &osName,
	})
	// 发行版 ID / 家族 / 版本 / 包管理器与展示名分开上报：
	// 服务端与插件内部都据此按家族分流，不依赖 os_name 的书写格式
	family, pkgMgr := string(info.Family), string(info.PackageMgr)
	metrics = append(metrics,
		&pb.Metric{Name: "os_id", StrValue: &info.ID},
		&pb.Metric{Name: "os_family", StrValue: &family},
		&pb.Metric{Name: "os_version_id", StrValue: &info.VersionID},
		&pb.Metric{Name: "pkg_mgr", StrValue: &pkgMgr},
	)
	// 获取内核版本
	_, kernel := utils.RunCmd("uname", "-r")
	metrics = append(metrics, &pb.Metric{
		Name:     "kernel",
		StrValue: &kernel,
	})

	// 获取agent版本
	ok, ver := utils.RunCmd("/opt/ocm-agent/ocm-agent", "-v")
	if !ok {
		ver = "Failed to get version"
	}
	metrics = append(metrics, &pb.Metric{
		Name:     "agent_ver",
		StrValue: &ver,
	})

	metrics = append(metrics, getMachineInfo()...)

	// 获取DNS记录
	dnsRecords := getDns()
	metrics = append(metrics, dnsRecords...)
	// 获取软件源：Debian 系读 apt 源，其余系统读 yum / dnf 的 .repo
	metrics = append(metrics, getRepos(info.Family, versionId, arch)...)
	// 获取系统uuid
	_, uuid, _ := readFileWithDefaultRet("/sys/devices/virtual/dmi/id/product_serial", "")
	metrics = append(metrics, &pb.Metric{
		Name:     "uuid",
		StrValue: &uuid,
	})

	// 获取开机时间
	bootTime, err := getBootTime()
	if err == nil {
		metrics = append(metrics, &pb.Metric{
			Name:     "uptime",
			NumValue: &bootTime,
			Tags: map[string]string{
				"unit": "second",
			},
		})
	}

	return &pb.MetricGroup{
		Name:    "base_info",
		Metrics: metrics,
	}
}

// getMachineInfo 采集跟机器本身相关的信息：
// 主机名、启动参数（/proc/cmdline）、grub 配置、
// 机器型号、服务器类型、kdump 状态等。
func getMachineInfo() []*pb.Metric {
	var metrics []*pb.Metric
	// 获取host信息
	hostInfo, _ := host.Info()
	metrics = append(metrics, &pb.Metric{
		Name:     "host_name",
		StrValue: &hostInfo.Hostname,
	})

	// 获取系统启动参数
	_, cmdLine, _ := readFileWithDefaultRet("/proc/cmdline", "")
	metrics = append(metrics, &pb.Metric{
		Name:     "cmd_line",
		StrValue: &cmdLine,
	})
	// 获取grub参数
	_, grub, _ := readFileWithDefaultRet("/etc/default/grub", "")
	metrics = append(metrics, &pb.Metric{
		Name:     "grub",
		StrValue: &grub,
	})
	// 获取机器型号
	_, model, _ := readFileWithDefaultRet("/sys/devices/virtual/dmi/id/product_name", "")
	metrics = append(metrics, &pb.Metric{
		Name:     "machine_model",
		StrValue: &model,
	})
	// 获取机器类型
	serverType := getServerType()
	metrics = append(metrics, &pb.Metric{
		Name:     "server_type",
		StrValue: &serverType,
	})
	// 获取kdump状态
	kdumpStatus := getKdumpStatus()
	metrics = append(metrics, &pb.Metric{
		Name:     "kdump_status",
		StrValue: &kdumpStatus,
	})
	return metrics
}

// readFileWithDefaultRet 读取 path 文件并返回去除首尾空白后的字符串。
// 返回值：(是否读取成功, 内容或 defaultVal, 错误)。读取失败时返回 defaultVal 作为托底值。
func readFileWithDefaultRet(path string, defaultVal string) (bool, string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return false, defaultVal, err
	}
	return true, strings.TrimSpace(string(content)), err
}

// getServerType 推断当前服务器运行环境类型。
// 返回值为 "docker"（容器）、"kvm"（虚拟机）或 "server"（物理机）。
func getServerType() string {
	if utils.IsFileExist("/sys/devices/system/clocksource/clocksource0/available_clocksource") {
		if isKvm() || isVirtTechDetected() || isPid2NotKthreadd() || isDmiProductVm() {
			return "kvm"
		}
		return "server"
	}
	return "docker"
}

// isKvm 通过检查可用时钟源列表中是否包含 kvm-clock 来判定是否运行在 KVM 虚拟机中。
func isKvm() bool {
	_, content, _ := readFileWithDefaultRet(
		"/sys/devices/system/clocksource/clocksource0/available_clocksource", "")
	if strings.Contains(content, "kvm-clock") {
		return true
	}
	return false
}

// isVirtTechDetected 调用 systemd-detect-virt，能成功运行则代表检测到某种虚拟化技术。
func isVirtTechDetected() bool {
	ok, _ := utils.RunCmd("systemd-detect-virt")
	return ok
}

// isPid2NotKthreadd 在物理机上 PID=2 通常为 kthreadd 且 SigIgn=ffffffffffffffff，
// 如果不满足这些特征则推测当前环境为虚拟机。
func isPid2NotKthreadd() bool {
	var pid2Comm, pid2Sigign string
	if utils.IsFileExist("/proc/2/comm") {
		_, pid2Comm, _ = readFileWithDefaultRet("/proc/2/comm", "")
	}
	if utils.IsFileExist("/proc/2/status") {
		_, content, _ := readFileWithDefaultRet("/proc/2/status", "")
		for _, line := range strings.Split(content, "\n") {
			trimedLine := strings.TrimSpace(line)
			if strings.HasPrefix(trimedLine, "SigIgn:") {
				fields := strings.Fields(trimedLine)
				if len(fields) == 2 {
					pid2Sigign = fields[1]
				}
			}
		}
	}
	return pid2Comm != "kthreadd" || pid2Sigign != "ffffffffffffffff"
}

// isDmiProductVm 检查 DMI product_name 是否为 cvm/kvm 等常见虚拟机标识字符串。
func isDmiProductVm() bool {
	_, content, _ := readFileWithDefaultRet("/sys/class/dmi/id/product_name", "")
	lowerContent := strings.ToLower(strings.TrimSpace(content))
	return lowerContent == "cvm" || lowerContent == "kvm" || lowerContent == "kvmkvmkvm"
}

// getKdumpStatus 获取 kdump 服务状态。
// 返回值："0" 未运行、"1" 运行中、"2" kdumpctl 命令本身执行失败。
func getKdumpStatus() string {
	isSuccess, output := utils.RunCmd("kdumpctl status")
	if !isSuccess {
		return "2"
	}
	if strings.Contains(output, "is not") {
		return "0"
	}
	return "1"
}

// getDns 从 /etc/resolv.conf 中解析 DNS 记录，
// 返回以记录类型（nameserver/search/...）为 tag、值为实际地址的指标列表。
func getDns() []*pb.Metric {
	var dnsRecords []*pb.Metric
	_, content, _ := readFileWithDefaultRet("/etc/resolv.conf", "")
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		lineParts := strings.Split(line, " ")
		dnsRecords = append(dnsRecords, &pb.Metric{
			Name:     "dns",
			StrValue: &lineParts[len(lineParts)-1],
			Tags:     map[string]string{"type": lineParts[0]},
		})
	}
	return dnsRecords
}

// getYumRepo 递归扫描指定路径下的所有 .repo 文件，
// 解析 ini 格式后返回每个 section 对应的指标。
// versionId 与 arch 用于替换 baseurl 中的 $releasever / $basearch 占位符。
func getYumRepo(path string, versionId string, arch string) []*pb.Metric {
	var repos []*pb.Metric
	if !utils.IsFileExist(path) { // 如果路径不存在则直接返回
		return repos
	}
	if utils.IsDir(path) { // 如果是目录则递归查找
		files, err := os.ReadDir(path)
		if err != nil {
			return repos
		}
		for _, file := range files {
			if !strings.Contains(file.Name(), ".repo") {
				continue
			}
			subPath := path + "/" + file.Name()
			repos = append(repos, getYumRepo(subPath, versionId, arch)...)
		}
		return repos
	}

	repoCfg, _ := ini.Load(path)
	for _, section := range repoCfg.Sections() {
		repoStr := applyRepoParam(section.Key("baseurl").String(), versionId, arch)
		repos = append(repos, &pb.Metric{
			Name:     "repo",
			StrValue: &repoStr,
			Tags: map[string]string{
				"sector":    applyRepoParam(section.Name(), versionId, arch),
				"name":      applyRepoParam(section.Key("name").String(), versionId, arch),
				"gpg_check": applyRepoParam(section.Key("gpgcheck").String(), versionId, arch),
				"enabled":   applyRepoParam(section.Key("enabled").String(), versionId, arch),
				"gpg_key":   applyRepoParam(section.Key("gpgkey").String(), versionId, arch),
			},
		})
	}
	return repos
}

// applyRepoParam 将 yum repo 配置中的 $releasever / $basearch 占位符替换为真实值。
// 注：底层调用 strings.Replace 传入 n=0 代表不进行任何替换（保留原有行为）。
func applyRepoParam(str string, versionId string, arch string) string {
	return strings.Replace(strings.Replace(str, "$releasever", versionId, 0), "$basearch", arch, 0)
}

// getBootTime 从 /proc/uptime 第一列获取系统运行时间（单位：秒，包含小数）。
func getBootTime() (float64, error) {
	ok, content, err := readFileWithDefaultRet("/proc/uptime", "")
	if !ok {
		return -1, err
	}
	val, err := strconv.ParseFloat(strings.Split(content, " ")[0], 64)
	return val, err
}
