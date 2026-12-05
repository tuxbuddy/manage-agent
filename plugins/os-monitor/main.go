package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/logger"
)

// setWorkingDir 将当前进程工作目录切换为可执行文件所在目录，
// 这样配置文件、日志、数据等使用相对路径时行为可预期。任一步骤失败将直接退出进程。
func setWorkingDir() {
	ex, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to get program path")
		os.Exit(1)
	}
	exPath := filepath.Dir(ex)

	err = os.Chdir(exPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to change working dir")
		os.Exit(1)
	}
}

// main 是 os-monitor 插件的入口：
// 1) 切换工作目录；2) 加载配置；3) 初始化日志；
// 4) 启动采集 Worker；5) 监听 SIGINT/SIGTERM 优雅停机。
func main() {
	setWorkingDir()

	var cfgPath string
	flag.StringVar(&cfgPath, "config", "app.conf.yml", "path to config file")
	flag.Parse()
	// 加载配置文件
	cfg, err := config.NewAppConfig(cfgPath)
	if err != nil {
		fmt.Printf("Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// 初始化日志
	_ = logger.InitLogger(cfg.App.LogLevel)

	logger.Info("OS Monitor started")

	// 创建工作器
	worker := NewWorker(cfg)

	// 设置信号处理
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// 启动工作器
	go worker.Start()

	// 等待停止信号
	select {
	case sig := <-sigCh:
		logger.Info("Received signal: %v", sig)
		worker.Stop()
		logger.Info("OS Monitor stopped gracefully")
	}
}
