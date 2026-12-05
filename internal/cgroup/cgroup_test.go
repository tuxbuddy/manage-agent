// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupV1MountPoint(t *testing.T) {
	tests := []struct {
		name       string
		controller string
		mountInfo  string
		want       string
	}{
		{
			// RHEL 7 / CentOS 7：cpu 与 cpuacct 合并挂载，目录名不是控制器名
			name:       "合并挂载 cpu,cpuacct",
			controller: "cpu",
			mountInfo: "30 24 0:27 / /sys/fs/cgroup/devices ro,nosuite shared:14 - cgroup cgroup devices\n" +
				"33 24 0:30 / /sys/fs/cgroup/cpu,cpuacct rw,nosuite nodev,noexec shared:17 - cgroup cgroup rw,cpu,cpuacct\n" +
				"36 24 0:33 / /sys/fs/cgroup/memory rw,nosuite nodev,noexec shared:20 - cgroup cgroup rw,memory\n",
			want: "/sys/fs/cgroup/cpu,cpuacct",
		},
		{
			name:       "标准独立挂载",
			controller: "memory",
			mountInfo: "36 24 0:33 / /sys/fs/cgroup/memory rw,nosuite nodev,noexec shared:20 - cgroup cgroup rw,memory\n" +
				"38 24 0:35 / /sys/fs/cgroup/cpu,cpuacct rw,nosuite nodev,noexec shared:22 - cgroup cgroup rw,cpu,cpuacct\n",
			want: "/sys/fs/cgroup/memory",
		},
		{
			// 控制器名是另一个挂载选项的前缀时不能误判
			name:       "只做整词匹配",
			controller: "cpu",
			mountInfo:  "38 24 0:35 / /sys/fs/cgroup/cpuset rw,nosuite shared:22 - cgroup cgroup rw,cpuset\n",
			want:       "/sys/fs/cgroup/cpu",
		},
		{
			name:       "没有任何 cgroup 挂载时退回约定路径",
			controller: "memory",
			mountInfo:  "36 35 98:0 / /sys rw,noatime - sysfs sysfs rw\n",
			want:       "/sys/fs/cgroup/memory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cgroupV1MountPoint(tt.controller, tt.mountInfo); got != tt.want {
				t.Fatalf("cgroupV1MountPoint(%q) = %q, want %q", tt.controller, got, tt.want)
			}
		})
	}
}

func TestV1CgroupDir_MountPointMissing(t *testing.T) {
	root := t.TempDir()

	dir, err := v1CgroupDir(filepath.Join(root, "cpu"), "ocm-agent")
	if err == nil {
		t.Fatalf("v1CgroupDir() = %q, nil; want error for unmounted controller", dir)
	}
	if dir != "" {
		t.Fatalf("v1CgroupDir() dir = %q, want empty", dir)
	}
	// 控制器未挂载时不能在 tmpfs 上留下普通目录
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("v1CgroupDir() created %v under %s, want nothing", entries, root)
	}
}

func TestV1CgroupDir_CreatesChildUnderMountPoint(t *testing.T) {
	mountPoint := filepath.Join(t.TempDir(), "cpu,cpuacct")
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	dir, err := v1CgroupDir(mountPoint, "ocm-agent")
	if err != nil {
		t.Fatalf("v1CgroupDir() error = %v", err)
	}
	if want := filepath.Join(mountPoint, "ocm-agent"); dir != want {
		t.Fatalf("v1CgroupDir() = %q, want %q", dir, want)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("child cgroup dir %q missing or not a directory: %v", dir, err)
	}
}
