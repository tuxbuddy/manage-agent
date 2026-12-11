package httpreport

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// collectHostPackages 读宿主机的软件包数据库。
//
// 为什么需要：k8s 部署下 agent 跑在 alpine 容器里，容器只有 apk，没有 rpm/dpkg-query，
// 原来的 collectPackages 直接返回 nil，控制台「软件包」页恒为「共 0 个包」（真实缺陷）。
// 宿主根可通过 OCM_HOST_ROOT 访问：
//   - Debian 系直接解析 /var/lib/dpkg/status；
//   - RPM 系（Kylin/CentOS/Rocky）容器里没有 rpm，chroot 进宿主根执行 rpm -qa 后解析。
func collectHostPackages() ([]InventoryPackage, bool) {
	if data, err := os.ReadFile(hostPath("var", "lib", "dpkg", "status")); err == nil {
		if packages := parseDpkgStatus(string(data)); len(packages) > 0 {
			return packages, true
		}
	}
	if packages, ok := collectRPMViaHost(); ok {
		return packages, true
	}
	return nil, false
}

// collectRPMViaHost 在宿主根里执行 rpm -qa 获取已安装包。
//
// 容器是 alpine，没有 rpm 二进制，也无法直接解析 BerkeleyDB 版 rpmdb
// （Kylin V10 的 /var/lib/rpm 是 Basenames/Packages 那套 BDB 文件），
// 所以借用宿主自己的 rpm：chroot 进去执行，输出按行解析。
func collectRPMViaHost() ([]InventoryPackage, bool) {
	root := hostRootEnv()
	if root == "" {
		return nil, false
	}
	bin := "/usr/bin/rpm"
	if !pathExists(filepath.Join(root, "usr", "bin", "rpm")) {
		if pathExists(filepath.Join(root, "bin", "rpm")) {
			bin = "/bin/rpm"
		} else {
			return nil, false
		}
	}
	cmd := exec.Command("chroot", root, bin, "-qa", "--qf", "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	packages := parsePackageLines(string(out), "rpm", true)
	if len(packages) == 0 {
		return nil, false
	}
	return packages, true
}

// collectPatches 采集补丁清单。
//
// RPM 系没有统一的「补丁」概念：离线环境里 dnf updateinfo 常常没有元数据，
// 所以这里取内核相关包（kernel / kernel-core / kernel-modules …）作为内核更新记录，
// 一行对应一个已安装的内核包：Kernel=版本号，Name=包名，Status=installed。
// Debian 系暂不提供（dpkg 侧没有等价的离线补丁源），保持为空而不是编数据。
func collectPatches() []InventoryPatch {
	root := hostRootEnv()
	if root == "" {
		return nil
	}
	bin := "/usr/bin/rpm"
	if !pathExists(filepath.Join(root, "usr", "bin", "rpm")) {
		if pathExists(filepath.Join(root, "bin", "rpm")) {
			bin = "/bin/rpm"
		} else {
			return nil
		}
	}
	cmd := exec.Command("chroot", root, bin, "-qa", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	patches := make([]InventoryPatch, 0, 16)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		if !strings.HasPrefix(name, "kernel") {
			continue
		}
		if strings.HasSuffix(name, "-headers") || strings.HasSuffix(name, "-devel") {
			continue
		}
		patches = append(patches, InventoryPatch{
			Kernel: strings.TrimSpace(parts[1]),
			Name:   name,
			Status: "installed",
		})
	}
	sort.Slice(patches, func(i, j int) bool {
		if patches[i].Kernel != patches[j].Kernel {
			return patches[i].Kernel < patches[j].Kernel
		}
		return patches[i].Name < patches[j].Name
	})
	return patches
}

func parseDpkgStatus(raw string) []InventoryPackage {
	packages := make([]InventoryPackage, 0, 1024)
	var name, version, arch string
	installed := false
	flush := func() {
		if name == "" || !installed {
			name, version, arch, installed = "", "", "", false
			return
		}
		item := InventoryPackage{Name: name, Version: version, Arch: arch, Source: "deb"}
		// 与容器内 dpkg-query 分支保持一致：Version 可能是 epoch:version-release。
		if idx := strings.LastIndex(item.Version, "-"); idx > 0 {
			item.Version = version[:idx]
			item.Release = version[idx+1:]
		}
		if epoch := strings.Index(item.Version, ":"); epoch > 0 {
			item.Version = item.Version[epoch+1:]
		}
		packages = append(packages, item)
		name, version, arch, installed = "", "", "", false
	}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "Package":
			name = strings.TrimSpace(value)
		case "Version":
			version = strings.TrimSpace(value)
		case "Architecture":
			arch = strings.TrimSpace(value)
		case "Status":
			installed = strings.HasSuffix(strings.TrimSpace(value), " installed")
		}
		if len(packages) >= maxInventoryPackages {
			break
		}
	}
	flush()
	return packages
}
