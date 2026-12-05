package utils

import "os"

// IsFileExist 判断文件是否存在
func IsFileExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsDir 判断路径是否是目录，如果不存在也返回false
func IsDir(path string) bool {
	stat, err := os.Stat(path)
	if err != nil {
		return false
	}
	return stat.IsDir()
}
