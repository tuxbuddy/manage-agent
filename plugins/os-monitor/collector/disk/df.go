package disk

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// DfTask 磁盘使用率采集任务
type DfTask struct {
	task.BaseTask
	cfg *config.AppConfig
}

// NewDfTask 创建磁盘使用率采集任务
func NewDfTask(cfg *config.AppConfig) *DfTask {
	return &DfTask{
		BaseTask: task.BaseTask{
			Name:        "disk_df",
			Interval:    cfg.Disk.Usage.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// DoCollect 收集磁盘使用率数据
func (d *DfTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	cmd := exec.Command("df", "-P", "-B", "1")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to execute df command: %v", err)
	}

	return d.ParseDfOutput(string(output), ts.UnixNano())
}

// ParseDfOutput 解析df命令输出
// skippedDfFilesystems 是容器/内核虚拟文件系统，不代表宿主机磁盘用量。
// shm / efivarfs 在带 /host 挂载的 Agent 容器里会大量出现（每个 Pod 一组），
// 不能上报成 disk_usage，否则会产生海量重复样本。
var skippedDfFilesystems = map[string]bool{
	"tmpfs":    true,
	"udev":     true,
	"devtmpfs": true,
	"shm":      true,
	"efivarfs": true,
}

// ignoredHostMountPrefixes 是 Agent 容器内 /host 视角下属于宿主机容器运行时、
// kubelet 卷/沙箱或内核虚拟文件系统的挂载前缀；这些不代表宿主机真实磁盘用量。
// 注意不能一刀切跳过所有 /host/*：/host/data、/host/boot 这类宿主机独立分区
// 是真实磁盘，需要保留（同一文件系统的重复挂载由 ParseDfOutput 按 filesystem 去重）。
var ignoredHostMountPrefixes = []string{
	"/host/dev",
	"/host/proc",
	"/host/sys",
	"/host/run",
	"/host/var/lib/kubelet",
	"/host/var/lib/docker",
	"/host/var/lib/containerd",
	"/host/var/lib/rancher",
}

// shouldSkipDfMount 过滤容器视角下的非宿主机磁盘挂载：
//   - /dev/loop* 等 loop 设备；
//   - 容器内 /host 下的宿主机容器 rootfs / shm / run 等嵌套挂载；
//     /host 本身及其真实块设备分区保留；
//   - 容器自身的 overlay 根文件系统（mountpoint=/）；
//   - 其他虚拟文件系统（tmpfs/shm/udev/devtmpfs/efivarfs）。
func shouldSkipDfMount(filesystem, mountpoint string) bool {
	if filesystem == "" {
		return true
	}
	if strings.HasPrefix(filesystem, "/dev/loop") || skippedDfFilesystems[filesystem] {
		return true
	}
	if filesystem == "overlay" && mountpoint == "/" {
		return true
	}
	for _, prefix := range ignoredHostMountPrefixes {
		if mountpoint == prefix || strings.HasPrefix(mountpoint, prefix+"/") {
			return true
		}
	}
	return false
}

// ParseDfOutput 解析 df -P -B 1 输出。宿主机磁盘按 filesystem 去重，只保留一条
// disk_usage，避免容器内 /host 下大量绑定挂载制造重复样本。
func (d *DfTask) ParseDfOutput(output string, ts int64) ([]*agent.Metric, error) {
	var metrics []*agent.Metric
	seen := make(map[string]struct{})

	lines := strings.Split(output, "\n")
	for i, line := range lines {
		// 跳过标题行和空行
		if i == 0 || line == "" {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 6 {
			continue
		}

		// 跳过特殊文件系统与容器内部挂载
		filesystem := parts[0]
		mountpoint := strings.Join(parts[5:], " ")
		if shouldSkipDfMount(filesystem, mountpoint) {
			continue
		}
		if _, dup := seen[filesystem]; dup {
			continue
		}

		totalBlocks, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		usedBlocks, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			continue
		}

		usage := 0.0
		if totalBlocks > 0 {
			usage = float64(usedBlocks) / float64(totalBlocks) * 100.0
		}

		seen[filesystem] = struct{}{}
		tags := map[string]string{
			"name": filesystem,
		}

		metrics = append(metrics,
			&agent.Metric{Name: "disk_usage", NumValue: &usage, TsNs: uint64(ts), Tags: tags},
		)
	}

	if len(metrics) == 0 {
		return nil, fmt.Errorf("no valid disk information found")
	}

	return metrics, nil
}
