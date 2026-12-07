package plugin

import (
	"fmt"
	"go.uber.org/zap"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// isFileExist 判断 path 是否存在（文件或目录），os.Stat 无错即视为存在。
func isFileExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Plugin 插件配置
type Plugin struct {
	Name        string `json:"name" yaml:"name" toml:"name"`
	Version     string `json:"version" yaml:"version" toml:"version"`
	Cron        string `json:"cron" yaml:"cron" toml:"cron"`
	ExecPath    string `json:"exec_path" yaml:"exec_path" toml:"exec_path"`
	Args        string `json:"args" yaml:"args" toml:"args"`
	Timeout     int    `json:"timeout" yaml:"timeout" toml:"timeout"`
	Enable      bool   `json:"enable" yaml:"enable" toml:"enable"`
	RunOnBoot   bool   `json:"run_on_boot" yaml:"run_on_boot" toml:"run_on_boot"`
	Description string `json:"description" yaml:"description" toml:"description"`
	// SourcePath 是插件配置文件路径，用于 enable/disable 时回写；不参与序列化。
	SourcePath string `json:"-" yaml:"-" toml:"-"`
	log        *zap.Logger
}

// Validate 插件配置校验
func (p *Plugin) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("module config: name is required")
	}
	if p.ExecPath == "" {
		return fmt.Errorf("module %q: exec_path is required", p.Name)
	}

	if !isFileExist(p.ExecPath) {
		return fmt.Errorf("module %q: exec_path does not exist", p.Name)
	}

	if p.Cron == "" {
		return fmt.Errorf("module %q: cron is required", p.Name)
	}

	// 处理cron表达式中的随机部分，保证同一进程生命周期内生成的随机值是固定的（启动时确定）
	cronExpr, err := p.EvaluateCronExpr()
	if err != nil {
		return fmt.Errorf("module %q: cron expression is invalid: %v", p.Name, err)
	}
	p.log.Debug("Evaluated cron expression", zap.String("cron", cronExpr))
	p.Cron = cronExpr

	if p.Timeout > 7200 {
		p.log.Warn("timeout is too long, setting to 7200",
			zap.String("name", p.Name), zap.Int("timeout", p.Timeout))
		p.Timeout = 7200
	}
	return nil
}

// ResolvedArgs 返回解析后的参数列表
func (p *Plugin) ResolvedArgs() []string {
	if p.Args == "" {
		return nil
	}
	return strings.Fields(p.Args)
}

// rRangePattern 匹配 R(min-max), 实现随机化范围内的数字
var rRangePattern = regexp.MustCompile(`R\((\d+)-(\d+)\)`)

// EvaluateCronExpr 处理cron表达式中的随机部分
func (p *Plugin) EvaluateCronExpr() (string, error) {
	p.log.Debug("Evaluating cron expression", zap.String("cron", p.Cron))
	result := rRangePattern.ReplaceAllStringFunc(p.Cron, func(match string) string {
		groups := rRangePattern.FindStringSubmatch(match)
		if len(groups) != 3 {
			return match
		}
		lo, err1 := strconv.Atoi(groups[1])
		hi, err2 := strconv.Atoi(groups[2])
		if err1 != nil || err2 != nil || lo > hi {
			return match
		}
		return strconv.Itoa(lo + rand.Intn(hi-lo+1))
	})
	return result, nil
}
