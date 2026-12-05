// Package dpkg 读取 DEB 系机器（Ubuntu / Debian 等）上已安装软件包的 package。
package dpkg

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// dpkgQueryFormat 让 dpkg-query 每行按 Tab 输出"状态 包名 版本 架构"，
// 避免解析人类可读格式。db:Status-Abbrev 为 "ii " 表示已正常安装。
const dpkgQueryFormat = "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n"

// installedFlag 是 dpkg-query 状态缩写中"期望状态=已安装、当前状态=已安装"的前两位。
const installedFlag = "ii"

// getDpkgPackages 调用 dpkg-query 列出已安装的 DEB 包，解析为与 RPM 采集一致的
// name + version / release / arch 指标。命令有 60 秒超时保护。
func getDpkgPackages() ([]*pb.Metric, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "dpkg-query", "-W", "-f="+dpkgQueryFormat)
	var outBuffer, errBuffer bytes.Buffer
	cmd.Stdout = &outBuffer
	cmd.Stderr = &errBuffer
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(errBuffer.String())
		if detail != "" {
			return nil, fmt.Errorf("failed to run dpkg-query: %w: %s", err, detail)
		}
		return nil, fmt.Errorf("failed to run dpkg-query: %w", err)
	}
	return parseDpkgPackages(outBuffer.String()), nil
}

// parseDpkgPackages 解析 dpkgQueryFormat 的输出，只保留状态为 "ii" 的包。
func parseDpkgPackages(output string) []*pb.Metric {
	var res []*pb.Metric
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) != 4 || !strings.HasPrefix(parts[0], installedFlag) {
			continue
		}
		name := parts[1]
		version, release := splitDebianVersion(parts[2])
		arch := parts[3]
		res = append(res, &pb.Metric{
			Name:     "package",
			StrValue: &name,
			Tags: map[string]string{
				"version": version,
				"release": release,
				"arch":    arch,
			},
		})
	}
	return res
}

// splitDebianVersion 把 Debian 版本号拆成版本与修订号两部分，与 RPM 的
// version / release 标签对齐。Debian 版本形如 [epoch:]upstream[-revision]，
// 最后一个连字符之后是修订号（upstream 自身可以含连字符），epoch 留在版本中。
// 没有修订号时 release 为空。
func splitDebianVersion(version string) (string, string) {
	if idx := strings.LastIndex(version, "-"); idx > 0 {
		return version[:idx], version[idx+1:]
	}
	return version, ""
}

// GetPkgs 获取机器上所有已安装的 DEB 包，输出与 rpm.GetPkgs 相同的 packages 指标组。
func GetPkgs() (*pb.MetricGroup, error) {
	pkgs, err := getDpkgPackages()
	if err != nil {
		return &pb.MetricGroup{}, err
	}
	return &pb.MetricGroup{
		Name:    "packages",
		Metrics: pkgs,
	}, nil
}
