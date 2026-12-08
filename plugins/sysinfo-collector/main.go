package main

import (
	"fmt"
	"time"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"github.com/tuxbuddy/manage-agent/plugins/sysinfo-collector/hardware"
	"github.com/tuxbuddy/manage-agent/plugins/sysinfo-collector/osinfo"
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

// pkgsPerMessage 是单个软件包上报分片包含的条数。SDK 单条消息上限 200KB，
// 真实主机数百上千个包整包上报必然超限被整体丢弃，必须分片。
const pkgsPerMessage = 500

// splitMetricGroup 把一个 MetricGroup 按固定条数拆成多个分片；
// 非分片场景（条数不超限）原样返回。
func splitMetricGroup(group *pb.MetricGroup, size int) []*pb.MetricGroup {
	if group == nil || len(group.Metrics) <= size {
		return []*pb.MetricGroup{group}
	}
	var chunks []*pb.MetricGroup
	for i := 0; i < len(group.Metrics); i += size {
		end := min(i+size, len(group.Metrics))
		chunks = append(chunks, &pb.MetricGroup{Metrics: group.Metrics[i:end]})
	}
	return chunks
}

// main 是 sysinfo_collector 插件的入口：
// 1) 顺序采集基础信息、内核模块、用户、硬件、系统参数、systemd、已安装软件包、日志；
// 2) 按 MetricGroup 逐组上报（软件包列表按固定条数分片），
//    避免单条消息超过 SDK 200KB 上限导致整份报告被丢弃。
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
	for _, group := range []*pb.MetricGroup{baseInfo, modules, users, systemd, sysArgs, logs} {
		pushMetricData(combineMetricsGroup(group))
	}
	for _, hw := range hardwares {
		pushMetricData(combineMetricsGroup(hw))
	}
	for _, chunk := range splitMetricGroup(pkgs, pkgsPerMessage) {
		pushMetricData(combineMetricsGroup(chunk))
	}
}
