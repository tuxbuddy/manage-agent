package main

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// lastLoginCommands 是查询用户最近登录记录的命令，按顺序尝试。
// Ubuntu 26.04 / Debian 13 起用 lastlog2 取代了 lastlog（输出列兼容，沿用同一解析）；
// lastlog2 是可选安装的包，且系统还没有任何登录记录（数据库尚未创建）时会以非 0 退出，
// 因此不能假定某个命令一定存在或一定成功。
var lastLoginCommands = []string{"lastlog", "lastlog2"}

// lastLoginReport 用 run 依次执行 lastLoginCommands，返回首个成功命令的输出；
// 全部失败时 ok 为 false。
func lastLoginReport(run func(cmd string, args ...string) (bool, string)) (bool, string) {
	for _, cmd := range lastLoginCommands {
		if ok, output := run(cmd); ok {
			return true, output
		}
	}
	return false, ""
}

// GetUsers 获取机器上所有用户以及最近登录时间
func GetUsers() *pb.MetricGroup {
	_, output := lastLoginReport(utils.RunCmd)
	var metrics []*pb.Metric
	for _, line := range strings.Split(strings.TrimSpace(output), "\n")[1:] {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		var loginFrom, lastLogin string
		userName := parts[0]
		currentIdx := 1
		if currentIdx < len(parts) && (strings.Contains(parts[currentIdx], "/") || strings.Contains(parts[currentIdx], "tty")) {
			currentIdx += 1
		}

		if currentIdx < len(parts) && strings.Contains(parts[currentIdx], ".") { // 如果包含了点，则认为是IP地址
			loginFrom = parts[currentIdx]
			currentIdx += 1
		}
		if currentIdx < len(parts) {
			lastLogin = strings.Join(parts[currentIdx:], " ")
		}
		group := getUserGroup(userName)
		metrics = append(metrics, &pb.Metric{
			Name:     "user",
			StrValue: &userName,
			Tags: map[string]string{
				"group":      group,
				"login_from": loginFrom,
				"last_login": lastLogin,
			},
		})
	}
	return &pb.MetricGroup{
		Name:    "users",
		Metrics: metrics,
	}
}

// getUserGroup 通过 `id -ng <user>` 命令查询指定用户的主组名称，
// 命令执行失败时返回空字符串。
func getUserGroup(user string) string {
	ok, output := utils.RunCmd("id", "-ng", user)
	if !ok {
		return ""
	}
	return strings.TrimSpace(output)
}
