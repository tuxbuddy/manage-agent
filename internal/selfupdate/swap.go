package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/protect"
)

// Swapper 负责二进制的备份、替换与回滚。
//
// gateway 模式下安装目录在 agent 启动时会被 chattr +i 锁住（见
// cmd/manage-agent/main.go），因此写文件前必须开一个「可写窗口」。
// 默认走 WithWriteWindow 的条件式窗口：门锁着才开、写完恢复，
// 普通目录上是纯 no-op —— HTTP 控制面模式的安装目录本就不该被锁，
// 无条件 +i 的旧行为会在一次升级后把它意外锁上。
type Swapper struct {
	// ExecPath 是当前运行二进制的绝对路径。
	ExecPath string
	// PrevPath 是回滚点（上一版本二进制）的路径。
	PrevPath string
	// Unprotect / Protect 是显式窗口实现（测试注入以断言时序）；
	// 都为 nil 时用默认的条件式窗口。
	Unprotect func(dir string) error
	Protect   func(dir string) error
	// Log 记录窗口操作的告警；可为 nil。
	Log logx.Logger
}

// Backup 把当前二进制备份为回滚点。
func (s *Swapper) Backup() error {
	if s.ExecPath == "" || s.PrevPath == "" {
		return errors.New("swapper: exec path and prev path are required")
	}
	if err := s.withWindow(func() error {
		return copyFileAtomic(s.ExecPath, s.PrevPath, 0o755)
	}); err != nil {
		return fmt.Errorf("backup binary: %w", err)
	}
	return nil
}

// Replace 用 staged 处的制品替换当前二进制。
//
// 同分区走 rename（原子）；跨分区先 copy+fsync 到 execPath+".new" 再 rename。
func (s *Swapper) Replace(staged string) error {
	if s.ExecPath == "" {
		return errors.New("swapper: exec path is required")
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		return fmt.Errorf("chmod staged binary: %w", err)
	}
	return s.withWindow(func() error {
		if err := os.Rename(staged, s.ExecPath); err == nil {
			return nil
		}
		// 跨设备：复制到同目录临时文件再原子改名。
		if err := copyFileAtomic(staged, s.ExecPath, 0o755); err != nil {
			return fmt.Errorf("replace binary: %w", err)
		}
		return nil
	})
}

// Rollback 用回滚点覆盖当前二进制，回到上一版本。
func (s *Swapper) Rollback() error {
	if s.ExecPath == "" || s.PrevPath == "" {
		return errors.New("swapper: exec path and prev path are required")
	}
	if _, err := os.Stat(s.PrevPath); err != nil {
		return fmt.Errorf("rollback point is missing: %w", err)
	}
	return s.withWindow(func() error {
		if err := copyFileAtomic(s.PrevPath, s.ExecPath, 0o755); err != nil {
			return fmt.Errorf("rollback binary: %w", err)
		}
		return nil
	})
}

// withWindow 在可写窗口内执行 fn：
//   - 注入了 Unprotect/Protect 时按「开窗 → 执行 → 关窗」走（测试断言时序用）；
//   - 否则用 WithWriteWindow 的条件式默认窗口（生产路径）。
func (s *Swapper) withWindow(fn func() error) error {
	dir := filepath.Dir(s.ExecPath)
	if s.Unprotect == nil && s.Protect == nil {
		return protect.WithWriteWindow(dir, s.Log, fn)
	}
	if s.Unprotect != nil {
		if err := s.Unprotect(dir); err != nil {
			return fmt.Errorf("open write window on %s: %w", dir, err)
		}
	}
	if s.Protect != nil {
		defer func() { _ = s.Protect(dir) }()
	}
	return fn()
}

// copyFileAtomic 先写 dst+".tmp"（fsync 后）再 rename 覆盖 dst。
func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
