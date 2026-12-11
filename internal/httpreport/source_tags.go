package httpreport

import (
	"os"
	"strings"
)

// 来源标识：克隆虚拟机共用 machine-id，注册到控制面的会是同一条 agent 记录。
// 累计计数器（net_rx_bytes/net_tx_bytes）在各机自开机起各自累加、基线不同，
// 上报到同一条记录后采样点在时间轴上交织，控制面与前端都无法从数值本身还原
// 「哪个点属于哪台机器」。因此上报时必须带上能区分物理机的来源标识：
//
//   - boot_id：/proc/sys/kernel/random/boot_id，每次启动重新生成。
//     克隆机之间 machine-id 相同但 boot_id 不同（实测 226.100/.110/.112/.114
//     四台共享 machine-id，boot_id 互不相同）。
//   - node：节点名，优先取 NODE_NAME（各集群 DaemonSet 已注入，取的是
//     spec.nodeName），其次取主机名。重启后不变，便于人读。
//
// 控制面把 tags 原样落到 metric_samples.tags，前端按这些 tag 分源后再差分，
// 就能得到每台物理机真实的速率，而不必再靠启发式猜测。
const (
	sourceTagBootID = "boot_id"
	sourceTagNode   = "node"
)

// sourceTags 返回本次上报的来源标识；完全读不到时返回空 map（不带 tag 上报）。
func sourceTags() map[string]string {
	tags := map[string]string{}
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			tags[sourceTagBootID] = id
		}
	}
	node := strings.TrimSpace(os.Getenv("NODE_NAME"))
	if node == "" {
		if name, err := os.Hostname(); err == nil {
			node = strings.TrimSpace(name)
		}
	}
	if node != "" {
		tags[sourceTagNode] = node
	}
	return tags
}
