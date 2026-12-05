// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package protect

import (
	"os/exec"

	"go.uber.org/zap"
)

// Protect 对安装目录设置 chattr +i 不可修改属性。
func Protect(dir string, log *zap.Logger) {
	if err := exec.Command("chattr", "+i", dir).Run(); err != nil {
		log.Warn("chattr +i failed (may need root)", zap.String("dir", dir), zap.Error(err))
	} else {
		log.Info("directory protected", zap.String("dir", dir))
	}
}

// Unprotect 移除安装目录的 chattr +i 不可修改属性。
func Unprotect(dir string, log *zap.Logger) {
	if err := exec.Command("chattr", "-i", dir).Run(); err != nil {
		log.Warn("chattr -i failed", zap.String("dir", dir), zap.Error(err))
	} else {
		log.Info("directory unprotected", zap.String("dir", dir))
	}
}
