// Package container 实现指标面的容器维度（manage-agent#69：cgroup/netns
// 归属）。归属解析与有界扫描已抽取到 plugins/sdk/containerattr（#82 D1-A：
// 与 kernel-monitor 共用同一份语义），本包保留 os-monitor 的 CPU/内存/
// netns 采样与指标发射。
package container

import (
	"github.com/tuxbuddy/manage-agent/plugins/sdk/containerattr"
)

// Attribution 是容器归属（字段缺席 = 路径中无法诚实得出，绝不猜）。
// 类型别名保持 #69 既有包内 API 与测试不变。
type Attribution = containerattr.Attribution

// ParseAttribution 解析 cgroup 相对路径的容器归属；非容器路径返回
// ok=false（宿主 cgroup 不发容器行）。实现与 kernel-monitor 共用
// plugins/sdk/containerattr（语义逐字对齐 #69）。
func ParseAttribution(rel string) (Attribution, bool) {
	return containerattr.ParseAttribution(rel)
}
