package main

import (
	"errors"
	"os/exec"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"

	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/dpkg"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/osinfo"
	rpmpkg "github.com/yi-nology/manage-agent/plugins/sysinfo-collector/rpm"
)

// packageQuery 表示可用于列出本机已安装软件包的查询命令。
type packageQuery string

// 软件包查询命令。
const (
	queryNone packageQuery = ""
	queryDPKG packageQuery = "dpkg-query"
	queryRPM  packageQuery = "rpm"
)

// errNoPackageQuery 表示当前系统没有可用的软件包查询命令。
var errNoPackageQuery = errors.New("no supported package query tool on this system")

// selectPackageQuery 按操作系统家族选择软件包查询命令。
// Debian 系以 dpkg 库为准（即使机器上另装了 rpm 命令）；RHEL / SUSE 系都用 rpm；
// 家族无法识别时按实际存在的命令回退。
func selectPackageQuery(family osinfo.Family, has func(string) bool) packageQuery {
	switch family {
	case osinfo.FamilyDebian:
		if has("dpkg-query") {
			return queryDPKG
		}
	case osinfo.FamilyRHEL, osinfo.FamilySUSE:
		if has("rpm") {
			return queryRPM
		}
	default:
		if has("dpkg-query") {
			return queryDPKG
		}
		if has("rpm") {
			return queryRPM
		}
	}
	return queryNone
}

// GetPkgs 采集本机已安装软件包。dpkg 与 rpm 两条路径输出相同的 packages 指标组
// （name + version / release / arch 标签），服务端无需区分包来源。
func GetPkgs(family osinfo.Family) (*pb.MetricGroup, error) {
	switch query := selectPackageQuery(family, commandExists); query {
	case queryDPKG:
		return dpkg.GetPkgs()
	case queryRPM:
		return rpmpkg.GetPkgs()
	default:
		return &pb.MetricGroup{}, errNoPackageQuery
	}
}

// commandExists 报告命令是否在当前 PATH 中可用。
func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
