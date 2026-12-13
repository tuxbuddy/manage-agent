package plugin

import (
	"testing"
)

// TestBuildSysProcAttrDropPrivileges（issue #5 验收：采集进程不以特权
// 运行）——配置 run_as_uid/run_as_gid 后插件子进程按降权身份启动；
// 未配置时只设进程组、继承 agent 身份（BPF 探针类特权插件的历史行为）。
func TestBuildSysProcAttrDropPrivileges(t *testing.T) {
	attr := buildSysProcAttr(&Plugin{Name: "a"})
	if !attr.Setpgid || attr.Credential != nil {
		t.Fatalf("default attr = %+v", attr)
	}

	uid, gid := 65534, 65534
	attr = buildSysProcAttr(&Plugin{Name: "b", RunAsUID: &uid, RunAsGid: &gid})
	if attr.Credential == nil || attr.Credential.Uid != 65534 || attr.Credential.Gid != 65534 {
		t.Fatalf("attr = %+v, want uid/gid 65534", attr)
	}

	// 只声明 UID：GID 取同值（service 用户惯例）。
	uidOnly := 1000
	attr = buildSysProcAttr(&Plugin{Name: "c", RunAsUID: &uidOnly})
	if attr.Credential == nil || attr.Credential.Uid != 1000 || attr.Credential.Gid != 1000 {
		t.Fatalf("attr = %+v, want gid fallback to uid", attr)
	}

	// 只声明 GID。
	gidOnly := 1001
	attr = buildSysProcAttr(&Plugin{Name: "d", RunAsGid: &gidOnly})
	if attr.Credential == nil || attr.Credential.Uid != 0 || attr.Credential.Gid != 1001 {
		t.Fatalf("attr = %+v", attr)
	}
}
