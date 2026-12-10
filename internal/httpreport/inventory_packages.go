package httpreport

import (
	"bufio"
	"os"
	"strings"
)

// collectHostPackages 读宿主机的软件包数据库。
//
// 为什么需要：k8s 部署下 agent 跑在 alpine 容器里，容器只有 apk，没有 rpm/dpkg-query，
// 原来的 collectPackages 直接返回 nil，控制台「软件包」页恒为「共 0 个包」（真实缺陷）。
// 宿主根可通过 OCM_HOST_ROOT 访问，Ubuntu/Debian 的已安装清单就是 /var/lib/dpkg/status。
//
// RPM 系主机暂不支持：rpmdb 是 sqlite / BerkeleyDB 二进制，需要 rpm 库解析头部，
// 不在镜像里硬啃二进制格式；取不到就返回 false，让上层保持「0 个包」而不是编造数据。
func collectHostPackages() ([]InventoryPackage, bool) {
	data, err := os.ReadFile(hostPath("var", "lib", "dpkg", "status"))
	if err != nil {
		return nil, false
	}
	packages := parseDpkgStatus(string(data))
	if len(packages) == 0 {
		return nil, false
	}
	return packages, true
}

// parseDpkgStatus 解析 dpkg 的 status 文件（RFC822 风格 stanza，空行分隔）。
// 只保留 Status 形如 "install ok installed" 的包：config-files / deinstall 等状态
// 在系统上并不存在可用文件，列出来会误导。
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
