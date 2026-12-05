// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

// SwapOsExitForTest 仅用于测试：把 restart.go 中的包级 osExit 替换为传入函数，
// 返回旧值以便恢复。命名以 _ForTest 结尾以提醒读者它不是公共 API。
func SwapOsExitForTest(fn func(int)) func(int) {
	old := osExit
	osExit = fn
	return old
}
