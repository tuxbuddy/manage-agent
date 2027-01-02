package httpreport

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestWorkflowCapabilities(t *testing.T) {
	cfg := config.ControlPlaneConfig{EnableOps: true, EnableInventory: true}
	if workflowCapabilities(cfg).manifest() != "" {
		t.Fatal("default inventory must never grant an action")
	}
	cfg.AllowFileDistribute = true
	if workflowCapabilities(cfg).Distribute {
		t.Fatal("no roots")
	}
	cfg.DistributionRoots = []string{t.TempDir()}
	if workflowCapabilities(cfg).manifest() != "file.distribute" {
		t.Fatal("distribution missing")
	}
	cfg.EnableInventory = false
	cfg.AllowReboot = true
	cfg.AllowPatchApply = true
	if workflowCapabilities(cfg) != (WorkflowCapabilities{}) {
		t.Fatal("missing inventory must revoke opt-ins")
	}
	cfg.EnableOps = false
	cfg.EnableInventory = true
	if workflowCapabilities(cfg).manifest() != "" {
		t.Fatal("ops disabled")
	}
	if (WorkflowCapabilities{Apply: true, Reboot: true, Distribute: true}).manifest() != "patch.apply,reboot,file.distribute" {
		t.Fatal("unexpected manifest")
	}
}
