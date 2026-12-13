package selfupdate

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/oekit/logx"
)

// DirImmutable 判断目录当前是否带不可变位（chattr/lsattr 的 i）。
//
// 没有 lsattr 的系统（macOS 开发机、精简容器镜像）一律返回 false：
// 那类环境根本设置不了不可变位，也就不存在需要打开的写窗口。
func DirImmutable(dir string) bool {
	lsattr, err := exec.LookPath("lsattr")
	if err != nil {
		return false
	}
	out, err := exec.Command(lsattr, "-d", dir).Output()
	if err != nil {
		// 目录不存在或文件系统不支持：按「没有不可变位」处理。
		return false
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return false
	}
	return strings.Contains(fields[0], "i")
}

// WithWriteWindow 在执行 fn 期间临时解除 dir 的不可修改属性，执行完恢复。
//
// 语义刻意做成「门锁着才开窗」：只有 dir 当前确实带不可变位时才动 chattr，
// 普通目录上它是纯 no-op。这一点很关键 —— 无条件 chattr +i 的旧行为会把
// 本来可写的目录意外锁上：protect.Protect 只在 gateway 模式执行，
// HTTP 控制面模式的安装目录本不该被锁，却会在一次升级后突然变不可写。
//
// chattr / lsattr 缺失或失败都按「没有不可变位」降级：真被挡住的写入会以
// EPERM 从 fn 自己返回，错误不会被吞掉。
func WithWriteWindow(dir string, log logx.Logger, fn func() error) error {
	if log == nil {
		log = logx.Nop()
	}
	if !DirImmutable(dir) {
		return fn()
	}
	if err := chattr(dir, "-i"); err != nil {
		log.Warn("open write window failed", "dir", dir, logx.ErrKey, err)
		// 继续执行：窗口若确实打不开，fn 会以 EPERM 失败并如实上报。
	}
	defer func() {
		if err := chattr(dir, "+i"); err != nil {
			log.Warn("restore immutable flag failed", "dir", dir, logx.ErrKey, err)
		}
	}()
	return fn()
}

// chattr 执行 chattr ±i。
func chattr(dir, op string) error {
	path, err := exec.LookPath("chattr")
	if err != nil {
		return err
	}
	if out, err := exec.Command(path, op, dir).CombinedOutput(); err != nil {
		return fmt.Errorf("chattr %s %s: %w (%s)", op, dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}
