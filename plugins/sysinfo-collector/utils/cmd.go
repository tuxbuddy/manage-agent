// Package utils 通用工具函数
package utils

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"time"
)

// RunCmd 执行系统命令，返回是否成功以及标准输出。
// 固定使用 C 语言环境：lscpu、systemctl、kdumpctl 等命令的输出会随系统语言
// 本地化，而调用方按英文标签解析结果，不能受宿主机 locale 影响。
// 同名环境变量只有最后一个生效，因此追加即可覆盖宿主机的设置。
func RunCmd(cmd string, args ...string) (bool, string) {
	timeOut := 10 * time.Second
	cmdObj := exec.Command(cmd, args...)
	cmdObj.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var out bytes.Buffer
	cmdObj.Stdout = &out

	if err := cmdObj.Start(); err != nil {
		return false, err.Error()
	}
	done := make(chan error, 1)
	go func() {
		done <- cmdObj.Wait()
	}()
	select {
	case err := <-done:
		if err != nil {
			return false, err.Error()
		}
		return true, strings.TrimSpace(out.String())
	case <-time.After(timeOut):
		// 超时后杀死进程
		_ = cmdObj.Process.Kill()
		return false, "cmd timeout"
	}
}
