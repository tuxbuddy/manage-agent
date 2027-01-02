package httpreport

import (
	"runtime"
	"strings"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// Inventory is the persistent declaration. Each pull reports current opt-ins
// again so disabling an action takes effect before the next inventory upload.
type WorkflowCapabilities struct {
	Assess     bool `json:"patch.assess"`
	Apply      bool `json:"patch.apply"`
	Reboot     bool `json:"reboot"`
	Distribute bool `json:"file.distribute"`
}

func workflowCapabilities(cfg config.ControlPlaneConfig) WorkflowCapabilities {
	if !cfg.EnableInventory {
		return WorkflowCapabilities{}
	}
	native := runtime.GOOS == "linux" && hostRootEnv() == ""
	assess := native && detectPackageManager() != ""
	return WorkflowCapabilities{
		Assess:     assess,
		Apply:      assess && cfg.EnableOps && cfg.AllowPatchApply,
		Reboot:     native && cfg.EnableOps && cfg.AllowReboot && bootID() != "",
		Distribute: cfg.EnableOps && cfg.AllowFileDistribute && len(cfg.DistributionRoots) > 0,
	}
}

func (c WorkflowCapabilities) manifest() string {
	var active []string
	if c.Apply {
		active = append(active, "patch.apply")
	}
	if c.Reboot {
		active = append(active, "reboot")
	}
	if c.Distribute {
		active = append(active, "file.distribute")
	}
	return strings.Join(active, ",")
}
