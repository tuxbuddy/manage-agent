package utils

import (
	"os"
)

// IsFileExist 检查文件是否存在
func IsFileExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsDir 检查路径是否为目录
func IsDir(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.IsDir()
}

// ReadFile 读取文件内容
func ReadFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

// ReadFileWithDefaultRet 读取文件内容，如果失败返回默认值
func ReadFileWithDefaultRet(path string, defaultRet string) (bool, string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return false, defaultRet, err
	}
	return true, string(content), nil
}
