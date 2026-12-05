// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package cgroup

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Apply 为 agent 进程应用 cgroup 资源限制。
func Apply(cgroupPath string, cpuPercent, memoryMB int) error {
	// 检测 cgroup 版本。
	if isCgroupV2() {
		return applyV2(cgroupPath, cpuPercent, memoryMB)
	}
	return applyV1(cgroupPath, cpuPercent, memoryMB)
}

func isCgroupV2() bool {
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	return err == nil
}

func applyV2(cgroupPath string, cpuPercent, memoryMB int) error {
	if err := os.MkdirAll(cgroupPath, 0755); err != nil {
		return fmt.Errorf("create cgroup dir: %w", err)
	}

	// 先把当前进程移入该 cgroup，再处理控制器：cgroup v2 规定父 cgroup 内还有进程时
	// 不能启用控制器，若 agent 是父 cgroup 里唯一的进程（例如容器内以 agent 为 1 号
	// 进程），移走之后父级才可以启用。
	pid := strconv.Itoa(os.Getpid())
	if err := writeFile(filepath.Join(cgroupPath, "cgroup.procs"), pid); err != nil {
		return fmt.Errorf("add process to cgroup: %w", err)
	}
	enableV2Controllers(cgroupPath, "cpu", "memory")

	// CPU: 每 100ms 周期内的配额（微秒）。
	// cpuPercent=50 表示每 100000us 周期内 50000us。
	if cpuPercent > 0 {
		quota := cpuPercent * 1000 // 每 100ms 的微秒数
		val := fmt.Sprintf("%d 100000", quota)
		if err := writeFile(filepath.Join(cgroupPath, "cpu.max"), val); err != nil {
			return fmt.Errorf("set cpu.max: %w", err)
		}
	}

	// 内存限制。
	if memoryMB > 0 {
		val := strconv.FormatInt(int64(memoryMB)*1024*1024, 10)
		if err := writeFile(filepath.Join(cgroupPath, "memory.max"), val); err != nil {
			return fmt.Errorf("set memory.max: %w", err)
		}
	}

	return nil
}

// enableV2Controllers 在给定 cgroup 的父级启用尚不可用的控制器，使该 cgroup 内的
// 控制文件可写。子 cgroup 的 cgroup.controllers 列出的是父级已启用的控制器，都在列
// 时不改动父级（systemd 主机上的默认路径即如此）；否则尽力启用，父级仍有其他进程
// 时内核会拒绝，这里不视为错误，随后写控制文件会给出明确报错。
func enableV2Controllers(cgroupPath string, controllers ...string) {
	available, err := os.ReadFile(filepath.Join(cgroupPath, "cgroup.controllers"))
	if err != nil {
		return
	}
	enabled := " " + strings.Join(strings.Fields(string(available)), " ") + " "
	var missing []string
	for _, controller := range controllers {
		if !strings.Contains(enabled, " "+controller+" ") {
			missing = append(missing, "+"+controller)
		}
	}
	if len(missing) == 0 {
		return
	}
	subtreeControl := filepath.Join(filepath.Dir(cgroupPath), "cgroup.subtree_control")
	//nolint:errcheck // 尽力而为：失败时由后续写 cpu.max / memory.max 报错
	_ = os.WriteFile(subtreeControl, []byte(strings.Join(missing, " ")), 0644)
}

func applyV1(cgroupPath string, cpuPercent, memoryMB int) error {
	// 各控制器的挂载点不同，且目录名不一定是控制器名（见 cgroupV1MountPoint）。
	mountInfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("read /proc/self/mountinfo: %w", err)
	}
	name := filepath.Base(cgroupPath)

	// CPU cgroup v1。
	if cpuPercent > 0 {
		cpuPath, err := v1CgroupDir(cgroupV1MountPoint("cpu", string(mountInfo)), name)
		if err != nil {
			return err
		}

		period := 100000 // 100 毫秒
		quota := cpuPercent * 1000
		if err := writeFile(filepath.Join(cpuPath, "cpu.cfs_period_us"), strconv.Itoa(period)); err != nil {
			return fmt.Errorf("set cpu.cfs_period_us: %w", err)
		}
		if err := writeFile(filepath.Join(cpuPath, "cpu.cfs_quota_us"), strconv.Itoa(quota)); err != nil {
			return fmt.Errorf("set cpu.cfs_quota_us: %w", err)
		}
		if err := writeFile(filepath.Join(cpuPath, "cgroup.procs"), strconv.Itoa(os.Getpid())); err != nil {
			return fmt.Errorf("add process to cpu cgroup: %w", err)
		}
	}

	// 内存 cgroup v1。
	if memoryMB > 0 {
		memPath, err := v1CgroupDir(cgroupV1MountPoint("memory", string(mountInfo)), name)
		if err != nil {
			return err
		}

		val := strconv.FormatInt(int64(memoryMB)*1024*1024, 10)
		if err := writeFile(filepath.Join(memPath, "memory.limit_in_bytes"), val); err != nil {
			return fmt.Errorf("set memory.limit_in_bytes: %w", err)
		}
		if err := writeFile(filepath.Join(memPath, "cgroup.procs"), strconv.Itoa(os.Getpid())); err != nil {
			return fmt.Errorf("add process to memory cgroup: %w", err)
		}
	}

	return nil
}

// cgroupV1MountPoint 返回 cgroup v1 下指定控制器的挂载点。
// 控制器可以合并挂载，目录名不一定是控制器名：例如 RHEL 7 / CentOS 7 把 cpu 和
// cpuacct 挂在 /sys/fs/cgroup/cpu,cpuacct 下。因此按 /proc/self/mountinfo 里的
// 挂载选项查找；找不到时退回约定路径 /sys/fs/cgroup/<controller>。
func cgroupV1MountPoint(controller string, mountInfo string) string {
	for _, line := range strings.Split(mountInfo, "\n") {
		// 行格式：36 35 98:0 /mnt1 /mnt2 rw,noatime shared:1 - cgroup cgroup rw,cpu,cpuacct
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		left := strings.Fields(line[:sep])
		right := strings.Fields(line[sep+3:])
		if len(left) < 5 || len(right) < 3 || right[0] != "cgroup" {
			continue
		}
		for _, opt := range strings.Split(right[2], ",") {
			if opt == controller {
				return left[4]
			}
		}
	}
	return "/sys/fs/cgroup/" + controller
}

// v1CgroupDir 在控制器挂载点下创建（或复用）名为 name 的子 cgroup 并返回其路径。
// 挂载点本身不存在时直接报错：此时继续 MkdirAll 只会在 tmpfs 上建出普通目录，
// 要到写控制文件时才失败，报错难以定位。
func v1CgroupDir(mountPoint, name string) (string, error) {
	if _, err := os.Stat(mountPoint); err != nil {
		return "", fmt.Errorf("cgroup v1 controller is not mounted at %s: %w", mountPoint, err)
	}
	dir := filepath.Join(mountPoint, name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return dir, nil
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(strings.TrimSpace(content)), 0644)
}
