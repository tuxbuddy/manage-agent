// Package osinfo 识别操作系统家族与包管理器，供 sysinfo-collector 的各采集项
// 按系统能力分流（例如 RHEL 系读 rpm 库、Debian 系读 dpkg 库）。
//
// 判定规则与 旧系统 仓库 scripts/lib/distro.sh 保持一致：先按 os-release 的
// ID 归入家族，ID 不认识时再回退到 ID_LIKE；包管理器以系统中实际存在的命令为准。
package osinfo

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strings"
)

// osReleasePath 是 systemd 约定的发行版信息文件，各主流发行版均提供。
const osReleasePath = "/etc/os-release"

// Family 表示操作系统家族。
type Family string

// 操作系统家族。
const (
	FamilyDebian  Family = "debian" // Ubuntu / Debian 及其衍生版
	FamilyRHEL    Family = "rhel"   // RHEL / CentOS / OpenCloudOS / TencentOS 等
	FamilySUSE    Family = "suse"   // openSUSE / SLES
	FamilyAlpine  Family = "alpine"
	FamilyUnknown Family = "unknown"
)

// PackageMgr 表示当前系统可用的包管理器。
type PackageMgr string

// 包管理器。
const (
	PackageMgrAPT     PackageMgr = "apt"
	PackageMgrDNF     PackageMgr = "dnf"
	PackageMgrYUM     PackageMgr = "yum"
	PackageMgrZypper  PackageMgr = "zypper"
	PackageMgrAPK     PackageMgr = "apk"
	PackageMgrUnknown PackageMgr = "unknown"
)

// Info 是一次探测的结果。
type Info struct {
	// ID 是 os-release 的 ID，如 ubuntu / debian / centos / opencloudos。
	ID string
	// IDLike 是 os-release 的 ID_LIKE，按空格拆分，表示所属或派生自的发行版。
	IDLike []string
	// VersionID 是 os-release 的 VERSION_ID，如 24.04 / 12 / 9。
	VersionID string
	// VersionCodename 是 os-release 的 VERSION_CODENAME，如 noble / bookworm；RHEL 系通常为空。
	VersionCodename string
	// PrettyName 是 os-release 的 PRETTY_NAME，适合直接展示。
	PrettyName string
	// Family 是操作系统家族。
	Family Family
	// PackageMgr 是当前系统可用的包管理器。
	PackageMgr PackageMgr
}

// 各家族的发行版 ID。ID_LIKE 的 token 只有 debian / rhel / fedora / suse / opensuse 几种取值，
// 家族归属直接在 classify 里回退，不需要单独的词表。
var familyIDs = map[Family][]string{
	FamilyDebian: {"debian", "ubuntu"},
	FamilyRHEL: {
		"rhel", "redhat", "centos", "fedora", "rocky", "rockylinux", "almalinux", "alma",
		"amzn", "amazon", "ol", "oracle", "oel", "scientific", "sl", "tencentos", "tlinux",
		"opencloudos", "anolis", "alinux", "alibaba-cloud-linux", "aliyunlinux", "openeuler",
		"euleros", "mariner", "cbl-mariner", "photon", "virtuozzo", "vzlinux", "clearos",
	},
	FamilySUSE:   {"opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "sled", "sle-hpc"},
	FamilyAlpine: {"alpine"},
}

// ErrNoOSRelease 表示没有读到 os-release。
var ErrNoOSRelease = errors.New("osinfo: os-release not found")

// Detect 读取本机 os-release，并结合实际存在的命令判定家族与包管理器。
// 读不到 os-release 时家族为 FamilyUnknown，包管理器仅按存在的命令推断。
func Detect() Info {
	// 读不到（文件不存在或无权限）时按空内容处理，不中断其余采集
	raw, _ := os.ReadFile(osReleasePath)
	fields, _ := parseOSRelease(string(raw))
	return buildInfo(fields, func(name string) bool {
		_, err := exec.LookPath(name)
		return err == nil
	})
}

// Parse 解析 os-release 内容并判定家族；包管理器固定为 PackageMgrUnknown，
// 需要时由调用方通过 ResolvePackageMgr 结合系统命令补齐。
func Parse(raw string) (Info, error) {
	fields, err := parseOSRelease(raw)
	if err != nil {
		return Info{Family: FamilyUnknown, PackageMgr: PackageMgrUnknown}, err
	}
	return buildInfo(fields, func(string) bool { return false }), nil
}

// ResolvePackageMgr 按家族选择包管理器，以 has 报告的实际存在的命令为准。
func ResolvePackageMgr(family Family, has func(string) bool) PackageMgr {
	switch family {
	case FamilyDebian:
		if has("apt-get") {
			return PackageMgrAPT
		}
	case FamilyAlpine:
		if has("apk") {
			return PackageMgrAPK
		}
	case FamilySUSE:
		if has("zypper") {
			return PackageMgrZypper
		}
	}
	if family == FamilyRHEL || family == FamilySUSE || family == FamilyUnknown {
		if has("dnf") {
			return PackageMgrDNF
		}
		if has("yum") {
			return PackageMgrYUM
		}
	}
	if family == FamilyUnknown {
		for _, candidate := range unknownFamilyCandidates {
			if has(candidate.cmd) {
				return candidate.mgr
			}
		}
	}
	return PackageMgrUnknown
}

// unknownFamilyCandidates 是家族未知时按顺序探测的命令，先命中者胜出。
var unknownFamilyCandidates = []struct {
	cmd string
	mgr PackageMgr
}{
	{"apt-get", PackageMgrAPT},
	{"zypper", PackageMgrZypper},
	{"apk", PackageMgrAPK},
}

// buildInfo 由 os-release 字段生成 Info；os-release 缺失或没有任何 ID 时家族为 unknown。
func buildInfo(fields map[string]string, has func(string) bool) Info {
	info := Info{
		ID:              fields["ID"],
		IDLike:          strings.Fields(fields["ID_LIKE"]),
		VersionID:       fields["VERSION_ID"],
		VersionCodename: fields["VERSION_CODENAME"],
		PrettyName:      fields["PRETTY_NAME"],
		Family:          classify(strings.ToLower(fields["ID"]), strings.ToLower(fields["ID_LIKE"])),
	}
	if info.PrettyName == "" {
		info.PrettyName = info.ID
	}
	info.PackageMgr = ResolvePackageMgr(info.Family, has)
	return info
}

// classify 先按 ID 判定家族，ID 不认识时回退到 ID_LIKE 的每个 token。
func classify(id, idLike string) Family {
	for family, ids := range familyIDs {
		for _, candidate := range ids {
			if id == candidate {
				return family
			}
		}
	}
	for _, token := range strings.Fields(idLike) {
		switch token {
		case "debian":
			return FamilyDebian
		case "rhel", "fedora":
			return FamilyRHEL
		case "suse", "opensuse":
			return FamilySUSE
		}
	}
	return FamilyUnknown
}

// parseOSRelease 解析 os-release：每行 KEY=VALUE，值可带成对的单引号或双引号。
// 文件为空或没有任何有效字段时返回 ErrNoOSRelease。
func parseOSRelease(raw string) (map[string]string, error) {
	fields := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		if key = strings.TrimSpace(key); key == "" {
			continue
		}
		fields[key] = unquote(strings.TrimSpace(value))
	}
	if len(fields) == 0 {
		return nil, ErrNoOSRelease
	}
	return fields, nil
}

// unquote 去掉 os-release 值两侧成对的引号，并还原双引号内的反斜杠转义。
func unquote(value string) string {
	if len(value) < 2 {
		return value
	}
	switch {
	case value[0] == '\'' && value[len(value)-1] == '\'':
		return value[1 : len(value)-1]
	case value[0] == '"' && value[len(value)-1] == '"':
		var b strings.Builder
		inner := value[1 : len(value)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				b.WriteByte(inner[i])
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return value
}
