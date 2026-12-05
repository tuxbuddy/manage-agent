// Package rpm 机器上RPM相关读取的package
package rpm

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"time"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// getRpmPackages 调用 `rpm -qa` 通过自定义 queryformat 输出 RPM 包列表，
// 用正则解析为 (name, arch, version, release) 四元组并构造为 Metric 列表。
// 命令存在 60 秒超时保护，超时或解析失败时返回错误。
func getRpmPackages() ([]*pb.Metric, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.Command(
		"rpm", "-qa", "--queryformat=\\[%{NAME}\\]--\\[%{ARCH}\\]--\\[%{VERSION}\\]--\\[%{RELEASE}\\]\\n")
	var outBuffer bytes.Buffer
	cmd.Stdout = &outBuffer

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var res []*pb.Metric
	select {
	case <-ctx.Done(): // 超时,可能是机器rpm文件损坏
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("failed to run rpm cmd, timeout")
	case err := <-done:
		if err != nil {
			return nil, err
		}

		output := outBuffer.String()
		pattern, err := regexp.Compile(`\[(.*?)\]--\[(.*?)\]--\[(.*?)\]--\[(.*?)\]\n`)
		if err != nil {
			return nil, fmt.Errorf("failed to compile regexp: %w", err)
		}
		pkgs := pattern.FindAllStringSubmatch(output, -1)
		for _, pkg := range pkgs {
			if len(pkg) < 5 {
				continue
			}
			name, arch, version, release := pkg[1], pkg[2], pkg[3], pkg[4]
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
	}
	return res, nil
}

// GetPkgs 获取机器上所有的RPM包
func GetPkgs() (*pb.MetricGroup, error) {
	pkgs, err := getRpmPackages()
	if err != nil {
		return &pb.MetricGroup{}, err
	}
	return &pb.MetricGroup{
		Name:    "packages",
		Metrics: pkgs,
	}, nil
}
