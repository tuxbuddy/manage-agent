package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Swapper 负责二进制的备份、替换与回滚。
//
// 安装目录在 agent 启动时会被 chattr +i 锁住（见 cmd/manage-agent/main.go），
// 因此写文件前必须有一个「可写窗口」：Unprotect → 写 → Protect。
// 目录属主与权限由 chattr 自身保证，这里只负责开关。
type Swapper struct {
	// ExecPath 是当前运行二进制的绝对路径。
	ExecPath string
	// PrevPath 是回滚点（上一版本二进制）的路径。
	PrevPath string
	// Unprotect 解除安装目录的不可修改属性；为 nil 时跳过。
	Unprotect func(dir string) error
	// Protect 恢复安装目录的不可修改属性；为 nil 时跳过。
	Protect func(dir string) error
}

// Backup 把当前二进制备份为回滚点。
func (s *Swapper) Backup() error {
	if s.ExecPath == "" || s.PrevPath == "" {
		return errors.New("swapper: exec path and prev path are required")
	}
	if err := copyFileAtomic(s.ExecPath, s.PrevPath, 0o755); err != nil {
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
	dir := filepath.Dir(s.ExecPath)
	if err := s.openWindow(dir); err != nil {
		return err
	}
	defer s.closeWindow(dir)

	if err := os.Rename(staged, s.ExecPath); err == nil {
		return nil
	}
	// 跨设备：复制到同目录临时文件再原子改名。
	if err := copyFileAtomic(staged, s.ExecPath, 0o755); err != nil {
		return fmt.Errorf("replace binary: %w", err)
	}
	return nil
}

// Rollback 用回滚点覆盖当前二进制，回到上一版本。
func (s *Swapper) Rollback() error {
	if s.ExecPath == "" || s.PrevPath == "" {
		return errors.New("swapper: exec path and prev path are required")
	}
	if _, err := os.Stat(s.PrevPath); err != nil {
		return fmt.Errorf("rollback point is missing: %w", err)
	}
	dir := filepath.Dir(s.ExecPath)
	if err := s.openWindow(dir); err != nil {
		return err
	}
	defer s.closeWindow(dir)

	if err := copyFileAtomic(s.PrevPath, s.ExecPath, 0o755); err != nil {
		return fmt.Errorf("rollback binary: %w", err)
	}
	return nil
}

// openWindow 解除安装目录的不可修改属性。
func (s *Swapper) openWindow(dir string) error {
	if s.Unprotect == nil {
		return nil
	}
	if err := s.Unprotect(dir); err != nil {
		return fmt.Errorf("open write window on %s: %w", dir, err)
	}
	return nil
}

// closeWindow 恢复安装目录的不可修改属性。
func (s *Swapper) closeWindow(dir string) {
	if s.Protect == nil {
		return
	}
	_ = s.Protect(dir)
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
