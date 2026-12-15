package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/bridge"
	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/logger"
)

// setWorkingDir 将当前进程工作目录切换为可执行文件所在目录，
// 这样配置文件（app.conf.yml + conf/*.yml）、日志等使用相对路径时行为
// 可预期。任一步骤失败将直接退出进程。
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

// main 是 exporter-bridge 插件入口（manage-agent#97 通用桥接底座，
// #96/#98/#99/#100/#101 为其配置实例）：
//  1. 切换工作目录；2) 加载 app.conf.yml + conf/*.yml 实例；
//  3. 初始化日志；4) 启动 Runtime（仅 enabled 且校验/能力探测通过的实例）
//     与推送 worker；5) 监听 SIGINT/SIGTERM 优雅停机（回收全部子进程）。
func main() {
	setWorkingDir()

	var cfgPath string
	flag.StringVar(&cfgPath, "config", "app.conf.yml", "path to config file")
	flag.Parse()
	cfg, err := bridge.Load(cfgPath, "conf")
	if err != nil {
		fmt.Printf("Failed to load config: %v\n", err)
		os.Exit(1)
	}

	_ = logger.InitLogger(cfg.App.LogLevel)

	worker := NewWorker(cfg)
	for name, st := range worker.Runtime().States() {
		switch st.Status {
		case bridge.StatusDisabled:
			logger.Info("exporter %s disabled (zero subprocess, zero scrape, zero series)", name)
		case bridge.StatusUnsupported:
			logger.Warn("exporter %s unsupported: %s", name, st.Reason)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go worker.Start()

	select {
	case <-sigCh:
		logger.Info("Received signal: %v", sigCh)
		worker.Stop()
		logger.Info("Exporter bridge stopped gracefully")
	}
}
