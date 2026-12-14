package utils

import "os"

// ReadFile 读取文件内容为字符串。
func ReadFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// IsDirExist 检查路径是否存在且是目录。
func IsDirExist(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
