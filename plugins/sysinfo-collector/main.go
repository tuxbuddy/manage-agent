package main

import (
	"fmt"
	"time"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sdk"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/hardware"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/osinfo"
)

// 插件标识与版本号，用于上报数据时填充 PluginData 头部信息。
const (
	// PluginName 插件名称，作为 SDK 上报的 plugin name 标识。
	PluginName = "sysinfo_collector"
	// Version 插件版本号，用于排查上报数据兼容性问题。
	Version = "v0.0.1"
)

// combineMetricsGroup 将多个 MetricGroup 打包为一个 MetricsData，
// 并使用当前纳秒时间戳作为 TsNs，便于服务端按时间对齐。
func combineMetricsGroup(groups ...*pb.MetricGroup) *pb.MetricsData {
	return &pb.MetricsData{
		TsNs:   uint64(time.Now().UnixNano()),
		Groups: groups,
	}
}

// pushMetricData 通过 SDK 将一次采集的 MetricsData 推送给本机的 agent，
// 失败时仅打印错误日志，不会中断当前进程。
func pushMetricData(data *pb.MetricsData) {
	if err := sdk.PushMetricsData(PluginName, Version, map[string]string{}, data); err != nil {
		fmt.Printf("push metric data failed: %v\n", err)
	}
}

// main 是 sysinfo_collector 插件的入口：
// 1) 顺序采集基础信息、内核模块、用户、硬件、系统参数、systemd、已安装软件包、日志；
// 2) 将这些 MetricGroup 合并为一个 MetricsData 并通过 SDK 上报。
func main() {
	// 识别操作系统家族：后续据此选择软件包查询命令与软件源配置
	info := osinfo.Detect()

	// 获取基础信息
	baseInfo := GetBaseInfo(info)
	// 获取内核模块, 这里也需要单独上报
	modules := GetModules()
	// 获取用户信息
	users := GetUsers()
	// 获取硬件信息
	hardwares := hardware.GetHardwares()
	// 获取系统参数
	sysArgs := GetSysArgs()
	// 获取systemd信息
	systemd := GetSystemd()
	// 获取已安装软件包（RHEL 系走 rpm，Debian 系走 dpkg）
	pkgs, _ := GetPkgs(info.Family)
	// 获取日志
	logs := GetLog()

	// 上报基础信息
	allGroups := append(
		[]*pb.MetricGroup{baseInfo, modules, users, systemd, sysArgs, pkgs, logs},
		hardwares...)
	if dumpEnabled() {
		dumpGroups(allGroups)
		return
	}
	pushMetricData(combineMetricsGroup(allGroups...))
}
