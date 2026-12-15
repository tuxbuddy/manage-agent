package bridge

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// 能力探测（#99/#100）：enabled 的实例先过 requires 条件组，不满足 →
// 结构化 unsupported（零子进程、零抓取、不影响其他实例），不刷屏。
//   - file：路径存在（目录/文件皆可），如 /proc/driver/nvidia；
//   - command：PATH 上存在可执行文件，如 nvidia-smi；
//   - glob：通配模式命中 ≥1 项，如 /dev/ipmi*。
//
// 检查在插件启动时执行一次（设备热插拔场景由运维重启插件生效——采集面
// 配置变更本就需重启插件）。

// sysProbe 把 OS 探测做成可注入函数：单测不依赖真实设备。
type sysProbe struct {
	stat     func(string) (os.FileInfo, error)
	lookPath func(string) (string, error)
	glob     func(string) ([]string, error)
}

func defaultSysProbe() *sysProbe {
	return &sysProbe{
		stat:     os.Stat,
		lookPath: exec.LookPath,
		glob:     filepath.Glob,
	}
}

// Check 评估条件组：至少一条满足 → (true, "")；全部不满足 →
// (false, 细节)；空组不检查 → (true, "")。
func (r *Requirements) Check(p *sysProbe) (bool, string) {
	if r == nil || len(r.AnyOf) == 0 {
		return true, ""
	}
	var details []string
	for _, req := range r.AnyOf {
		ok, why := checkRequirement(req, p)
		if ok {
			return true, ""
		}
		details = append(details, why)
	}
	return false, strings.Join(details, "; ")
}

// Satisfied 用真实 OS 探测评估条件组（Runtime 启动路径用）。
func (r *Requirements) Satisfied() (bool, string) {
	return r.Check(defaultSysProbe())
}

func checkRequirement(req Requirement, p *sysProbe) (bool, string) {
	value := strings.TrimSpace(req.Value)
	if value == "" {
		return false, fmt.Sprintf("%s: empty value", req.Kind)
	}
	switch req.Kind {
	case "file":
		if _, err := p.stat(value); err != nil {
			return false, fmt.Sprintf("file %s missing", value)
		}
		return true, ""
	case "command":
		if _, err := p.lookPath(value); err != nil {
			return false, fmt.Sprintf("command %s not in PATH", value)
		}
		return true, ""
	case "glob":
		matches, err := p.glob(value)
		if err != nil || len(matches) == 0 {
			return false, fmt.Sprintf("glob %s matched nothing", value)
		}
		return true, ""
	default:
		return false, fmt.Sprintf("unknown requirement kind %q", req.Kind)
	}
}
