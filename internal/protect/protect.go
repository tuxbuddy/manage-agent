// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package protect

import (
	"os/exec"

	"github.com/oekit/logx"
)

// Protect 对安装目录设置 chattr +i 不可修改属性。
func Protect(dir string, log logx.Logger) {
	if err := exec.Command("chattr", "+i", dir).Run(); err != nil {
		log.Warn("chattr +i failed (may need root)", "dir", dir, logx.ErrKey, err)
	} else {
		log.Info("directory protected", "dir", dir)
	}
}

// Unprotect 移除安装目录的 chattr +i 不可修改属性。
func Unprotect(dir string, log logx.Logger) {
	if err := exec.Command("chattr", "-i", dir).Run(); err != nil {
		log.Warn("chattr -i failed", "dir", dir, logx.ErrKey, err)
	} else {
		log.Info("directory unprotected", "dir", dir)
	}
}
