package httpreport

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
	"github.com/tuxbuddy/manage-plugins/sdk"
)

const maxInventoryPackages = 20000

// inventoryExecTimeout 是单条清单采集命令的超时（#118）：rpm -qa 在慢盘或
// 数据库损坏的主机上可以挂很久，超时按「该项 unsupported」降级而不是拖死
// 整轮采集。
const inventoryExecTimeout = 60 * time.Second

// inventoryExecOutput 在固定超时下执行清单采集命令；超时/失败都返回 error，
// 由调用方按既有口径把该项降级为空（unsupported），不影响其余项。
func inventoryExecOutput(name string, args ...string) ([]byte, error) {
	return inventoryExecOutputWithTimeout(inventoryExecTimeout, name, args...)
}

// inventoryExecOutputWithTimeout 是可注入超时的变体（测试用）。
func inventoryExecOutputWithTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

// CollectInventory 采集节点软件包/补丁/插件/系统参数清单；Linux 有效。
// plugins 非空时使用插件管理器的完整快照（配置 + 运行状态）；否则退化为扫描插件目录文件名。
func CollectInventory(dataDir string, plugins PluginController) Inventory {
	inventory := Inventory{
		OSKernel: readKernel(),
		CPUCount: runtime.NumCPU(),
	}
	if total, used, ok := (&metricsCollector{}).readMemory(); ok {
		inventory.MemoryKB = total
		_ = used
	}
	if total, _, ok := readDisk("/"); ok {
		inventory.DiskKB = total
	}
	if packages, ok := collectPackages(); ok {
		inventory.Packages = packages
	}
	if patches := collectPatches(); len(patches) > 0 {
		inventory.Patches = patches
	}
	inventory.SystemArgs = collectSystemArgs()
	inventory.Plugins = collectPluginInventory(dataDir, plugins)
	// 主机资产四类：用户 / 网卡 / 磁盘 / PCI（原版主机详情页签的数据来源）。
	inventory.Users = collectUsers()
	inventory.NICs = collectNICs()
	inventory.Disks = collectDisks()
	inventory.PCI = collectPCI()
	return inventory
}

func collectPluginInventory(dataDir string, plugins PluginController) []InventoryPlugin {
	if plugins == nil {
		return collectPlugins(dataDir)
	}
	snapshots := plugins.Snapshot()
	out := make([]InventoryPlugin, 0, len(snapshots))
	for _, item := range snapshots {
		out = append(out, InventoryPlugin{
			Name: item.Name, Version: item.Version, Status: item.Status,
			Enabled: item.Enabled, Cron: item.Cron, RunOnBoot: item.RunOnBoot,
			Description: item.Description, Running: item.Running, PID: item.PID,
			LastRunAt: item.LastRunAt, LastExitCode: item.LastExitCode,
			LastMessage:  item.LastMessage,
			SDKVersion:   item.SDKVersion,
			Capabilities: item.Capabilities,
		})
	}
	return out
}

// mergeSDKRegistrations 把数据通道的实连握手登记（issue #6）按插件名合并
// 进插件清单：negotiated_sdk_version 让控制面看到「声明版本 vs 实连协商
// 版本」。server 为 nil（socket 未启动）时是 no-op。
func mergeSDKRegistrations(plugins []InventoryPlugin, server *dc.Server) {
	if server == nil {
		return
	}
	byName := make(map[string]sdk.Registration)
	for _, reg := range server.SDKRegistrations() {
		byName[reg.Plugin] = reg
	}
	for i := range plugins {
		if reg, ok := byName[plugins[i].Name]; ok {
			plugins[i].NegotiatedSDKVersion = reg.NegotiatedVersion
		}
	}
}

func readKernel() string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(data))
	}
	out, err := inventoryExecOutput("uname", "-r")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func collectPackages() ([]InventoryPackage, bool) {
	// k8s 部署：容器里没有 rpm/dpkg-query，必须读宿主数据库（见 inventory_packages.go）。
	// 裸机 / systemd 部署没有 OCM_HOST_ROOT，仍走原来的本地命令。
	if hostRootEnv() != "" {
		if packages, ok := collectHostPackages(); ok {
			return packages, true
		}
	}
	if pathExists("/usr/bin/rpm") || pathExists("/bin/rpm") {
		out, err := inventoryExecOutput("rpm", "-qa", "--qf", "%{NAME}|%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}|%{RELEASE}|%{ARCH}\n")
		if err != nil {
			return nil, false
		}
		return parsePackageLines(string(out), "rpm", true), true
	}
	if pathExists("/usr/bin/dpkg-query") || pathExists("/bin/dpkg-query") {
		out, err := inventoryExecOutput("dpkg-query", "-W", "-f=${Package}|${Version}|${Architecture}\n")
		if err != nil {
			return nil, false
		}
		return parsePackageLines(string(out), "deb", false), true
	}
	return nil, false
}

func parsePackageLines(raw, source string, hasRelease bool) []InventoryPackage {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) > maxInventoryPackages {
		lines = lines[:maxInventoryPackages]
	}
	packages := make([]InventoryPackage, 0, len(lines))
	for _, line := range lines {
		fields := strings.Split(line, "|")
		if len(fields) < 3 || strings.TrimSpace(fields[0]) == "" {
			continue
		}
		item := InventoryPackage{Name: fields[0], Version: fields[1], Source: source}
		if hasRelease && len(fields) >= 4 {
			item.Version = strings.TrimPrefix(item.Version, "0:")
			item.Release = fields[2]
			item.Arch = fields[3]
		} else if !hasRelease {
			// dpkg 的 Version 可能包含 epoch:version-release，拆出 release 便于展示。
			version := item.Version
			if idx := strings.LastIndex(version, "-"); idx > 0 {
				item.Version = version[:idx]
				item.Release = version[idx+1:]
			}
			item.Arch = fields[2]
		}
		packages = append(packages, item)
	}
	return packages
}

func collectSystemArgs() []InventorySystemArg {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return nil
	}
	args := strings.Fields(string(data))
	out := make([]InventorySystemArg, 0, len(args)+1)
	if id := bootID(); id != "" {
		out = append(out, InventorySystemArg{Name: bootArg, Value: id})
	}
	for _, arg := range args {
		name, value, _ := strings.Cut(arg, "=")
		if name != bootArg {
			out = append(out, InventorySystemArg{Name: name, Value: value})
		}
	}
	return out
}

func collectPlugins(dataDir string) []InventoryPlugin {
	entries, err := os.ReadDir(filepath.Join(dataDir, "plugins"))
	if err != nil {
		return nil
	}
	plugins := make([]InventoryPlugin, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		plugins = append(plugins, InventoryPlugin{Name: entry.Name(), Status: "installed"})
	}
	return plugins
}

func readFirstLine(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		return scanner.Text()
	}
	return ""
}
