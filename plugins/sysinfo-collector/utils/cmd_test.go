package utils

import (
	"runtime"
	"strings"
	"testing"
)

func TestRunCmd_Success(t *testing.T) {
	// echo 在 darwin/linux 上都存在
	ok, out := RunCmd("echo", "hello")
	if !ok {
		t.Fatalf("RunCmd echo failed: %s", out)
	}
	if out != "hello" {
		t.Errorf("output = %q, want %q (TrimSpace)", out, "hello")
	}
}

func TestRunCmd_NotFound(t *testing.T) {
	ok, out := RunCmd("definitely-not-an-existing-command-12345")
	if ok {
		t.Errorf("RunCmd should fail for missing command, got out=%q", out)
	}
	if out == "" {
		t.Errorf("error message should not be empty")
	}
}

func TestRunCmd_NonZeroExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skip on windows")
	}
	// 'false' 是一个保证退出码为 1 的命令
	ok, _ := RunCmd("false")
	if ok {
		t.Errorf("RunCmd should report failure when command exits with non-zero")
	}
}

func TestRunCmd_TrimsOutput(t *testing.T) {
	// printf 不会自动添加换行，但 echo 会，验证输出被 TrimSpace
	ok, out := RunCmd("echo", "  with-padding  ")
	if !ok {
		t.Fatalf("RunCmd echo failed: %s", out)
	}
	if strings.HasPrefix(out, " ") || strings.HasSuffix(out, " ") || strings.Contains(out, "\n") {
		t.Errorf("output not trimmed: %q", out)
	}
}

func TestRunCmd_ForcesCLocale(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skip on windows")
	}
	// 即使宿主机设置了其他语言，命令也应运行在 C 语言环境下：
	// lscpu、systemctl 等命令的输出会随 locale 本地化，调用方按英文标签解析
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	t.Setenv("LANG", "zh_CN.UTF-8")
	ok, out := RunCmd("sh", "-c", "echo $LC_ALL/$LANG")
	if !ok {
		t.Fatalf("RunCmd sh failed: %s", out)
	}
	if out != "C/C" {
		t.Errorf("locale = %q, want C/C", out)
	}
}
