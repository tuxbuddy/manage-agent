// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"archive/tar"
	archiveZip "archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// unpackTarGz 把 src 指向的 gzip tar 包解压到 workDir 下。
//
// 安全约束（防止 path traversal）：
//   - tar entry 的 name 中不得包含 ".."；
//   - tar entry 的 name 不得是绝对路径；
//   - 任何 entry 解压出来后的绝对路径必须严格落在 workDir 的子树之内。
//
// 满足约束时按条目类型分别创建目录、普通文件；不处理 hard/sym link
// 与设备文件——一方面当前业务用例只有 run.sh + 辅助资源，另一方面
// symlink 可以绕过 path traversal 检查，安全简化。
func unpackTarGz(src, workDir string) error {
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open tar: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gz.Close()

	// 预先算出 workDir 的规范绝对路径，用来校验每个 entry 的归属。
	absRoot, err := filepath.Abs(workDir)
	if err != nil {
		return fmt.Errorf("abs workdir: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0755); err != nil {
		return fmt.Errorf("mkdir workdir: %w", err)
	}

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar next: %w", err)
		}
		if err := writeEntry(tr, hdr, absRoot); err != nil {
			return err
		}
	}
}

// writeEntry 按 entry 类型落盘；碰到违规 name 立即返回 error，调用方
// 负责把整个 workDir 删掉以免留下半解压目录。
func writeEntry(tr *tar.Reader, hdr *tar.Header, absRoot string) error {
	name := hdr.Name
	// 1. 拒绝绝对路径 entry。
	if filepath.IsAbs(name) {
		return fmt.Errorf("path traversal detected: absolute path %q", name)
	}
	// 2. 拒绝含 .. 的 entry。split 后逐段检查，避免 "../" 之外的形式漏网。
	for _, part := range strings.Split(filepath.ToSlash(name), "/") {
		if part == ".." {
			return fmt.Errorf("path traversal detected: %q", name)
		}
	}
	// 3. 规范化后复核落点严格落在 absRoot 之内。Clean 会把 "a/b/../c"
	//    收敛成 "a/c"，保证字符串前缀比对可信。
	target := filepath.Join(absRoot, name)
	cleaned, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("abs entry: %w", err)
	}
	if !strings.HasPrefix(cleaned, absRoot+string(filepath.Separator)) &&
		cleaned != absRoot {
		return fmt.Errorf("path traversal detected: escapes workdir: %q", name)
	}

	switch hdr.Typeflag {
	case tar.TypeDir:
		// 目录 entry 保留原始 mode 低 9 位做权限，若为零则退默认 0755。
		mode := os.FileMode(hdr.Mode) & 0777
		if mode == 0 {
			mode = 0755
		}
		if err := os.MkdirAll(cleaned, mode); err != nil {
			return fmt.Errorf("mkdir %q: %w", name, err)
		}
	case tar.TypeReg, tar.TypeRegA:
		if err := os.MkdirAll(filepath.Dir(cleaned), 0755); err != nil {
			return fmt.Errorf("mkdir parent of %q: %w", name, err)
		}
		mode := os.FileMode(hdr.Mode) & 0777
		if mode == 0 {
			mode = 0644
		}
		out, err := os.OpenFile(cleaned, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
		if err != nil {
			return fmt.Errorf("create %q: %w", name, err)
		}
		if _, err := io.Copy(out, tr); err != nil {
			_ = out.Close()
			return fmt.Errorf("copy %q: %w", name, err)
		}
		if err := out.Close(); err != nil {
			return fmt.Errorf("close %q: %w", name, err)
		}
	default:
		// 忽略 symlink / hardlink / device 等类型；见函数头注释。
		// 这里选择静默跳过而非报错，以兼容第三方打包器塞入 PAX
		// global header 或 directory ACL 条目。
	}
	return nil
}

// unpackAuto 根据文件魔数自动选择 tar.gz 或 zip 解压。
func unpackAuto(src, workDir string) error {
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	var magic [4]byte
	_, _ = f.Read(magic[:])
	f.Close()

	// ZIP magic: PK\x03\x04
	if magic[0] == 0x50 && magic[1] == 0x4B && magic[2] == 0x03 && magic[3] == 0x04 {
		return unpackZip(src, workDir)
	}
	// 默认走 tar.gz
	return unpackTarGz(src, workDir)
}

// unpackZip 把 src 指向的 zip 包解压到 workDir 下。
// 安全约束同 unpackTarGz：拒绝 path traversal。
func unpackZip(src, workDir string) error {
	absRoot, err := filepath.Abs(workDir)
	if err != nil {
		return fmt.Errorf("abs workdir: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0755); err != nil {
		return fmt.Errorf("mkdir workdir: %w", err)
	}

	r, err := zipOpen(src)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	for _, zf := range r.File {
		name := zf.Name
		// 安全检查
		if filepath.IsAbs(name) {
			return fmt.Errorf("path traversal detected: absolute path %q", name)
		}
		for _, part := range strings.Split(filepath.ToSlash(name), "/") {
			if part == ".." {
				return fmt.Errorf("path traversal detected: %q", name)
			}
		}

		target := filepath.Join(absRoot, name)
		cleaned, err := filepath.Abs(target)
		if err != nil {
			return fmt.Errorf("abs entry: %w", err)
		}
		if !strings.HasPrefix(cleaned, absRoot+string(filepath.Separator)) && cleaned != absRoot {
			return fmt.Errorf("path traversal detected: escapes workdir: %q", name)
		}

		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(cleaned, 0755); err != nil {
				return fmt.Errorf("mkdir %q: %w", name, err)
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(cleaned), 0755); err != nil {
			return fmt.Errorf("mkdir parent of %q: %w", name, err)
		}

		mode := zf.Mode() & 0777
		if mode == 0 {
			mode = 0644
		}
		out, err := os.OpenFile(cleaned, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
		if err != nil {
			return fmt.Errorf("create %q: %w", name, err)
		}

		rc, err := zf.Open()
		if err != nil {
			out.Close()
			return fmt.Errorf("open zip entry %q: %w", name, err)
		}
		if _, err := io.Copy(out, rc); err != nil {
			rc.Close()
			out.Close()
			return fmt.Errorf("copy %q: %w", name, err)
		}
		rc.Close()
		out.Close()
	}
	return nil
}

// zipOpen 是对 archive/zip.OpenReader 的包装，方便测试替换。
var zipOpen = defaultZipOpen

func defaultZipOpen(name string) (*zipReadCloser, error) {
	r, err := archiveZip.OpenReader(name)
	if err != nil {
		return nil, err
	}
	return &zipReadCloser{r}, nil
}

// zipReadCloser 包装 archive/zip.ReadCloser 使接口统一。
type zipReadCloser struct {
	*archiveZip.ReadCloser
}

// UnpackTarGz 是 unpackTarGz 的导出包装：供 httpreport 等 Web 通道
// 执行器复用同一套带 path-traversal 防护的解包实现。
func UnpackTarGz(src, workDir string) error {
	return unpackTarGz(src, workDir)
}
