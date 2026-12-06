package httpreport

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const maxInventoryPackages = 20000

// CollectInventory 采集节点软件包/补丁/插件/系统参数清单；Linux 有效。
func CollectInventory(dataDir string) Inventory {
	inventory := Inventory{
		OSKernel: readKernel(),
		CPUCount: runtime.NumCPU(),
	}
	if total, used, ok := readMemory(); ok {
		inventory.MemoryKB = total
		_ = used
	}
	if total, _, ok := readDisk("/"); ok {
		inventory.DiskKB = total
	}
	if packages, ok := collectPackages(); ok {
		inventory.Packages = packages
	}
	inventory.SystemArgs = collectSystemArgs()
	inventory.Plugins = collectPlugins(dataDir)
	return inventory
}

func readKernel() string {
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(data))
	}
	out, err := exec.Command("uname", "-r").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func collectPackages() ([]InventoryPackage, bool) {
	if pathExists("/usr/bin/rpm") || pathExists("/bin/rpm") {
		out, err := exec.Command("rpm", "-qa", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n").Output()
		if err != nil {
			return nil, false
		}
		return parsePackageLines(string(out), "rpm", true), true
	}
	if pathExists("/usr/bin/dpkg-query") || pathExists("/bin/dpkg-query") {
		out, err := exec.Command("dpkg-query", "-W", "-f=${Package}|${Version}|${Architecture}\n").Output()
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
	out := make([]InventorySystemArg, 0, len(args))
	for _, arg := range args {
		name, value, _ := strings.Cut(arg, "=")
		out = append(out, InventorySystemArg{Name: name, Value: value})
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
