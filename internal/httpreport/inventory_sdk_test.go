package httpreport

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"

	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// fakePluginsForSDK 是 PluginController 的最小桩：返回带能力声明的快照。
type fakePluginsForSDK struct{}

func (fakePluginsForSDK) Snapshot() []plugin.Status {
	return []plugin.Status{{
		Name: "sample", Version: "1.0.0", Status: "idle", Enabled: true,
		SDKVersion:   sdk.SDKVersion,
		Capabilities: &sdk.Capabilities{Name: "sample.cap", RiskLevel: sdk.RiskLevelLow, ReadOnly: true},
	}}
}

func (fakePluginsForSDK) RunNow(string) error           { return nil }
func (fakePluginsForSDK) StopNow(string) error          { return nil }
func (fakePluginsForSDK) SetEnabled(string, bool) error { return nil }
func (fakePluginsForSDK) Reload(string) error           { return nil }

// TestCollectPluginInventory_Capabilities 验收 issue #6「插件能力可被控制面
// 发现」：manifest 声明随插件清单上报（sdk_version / capabilities）。
func TestCollectPluginInventory_Capabilities(t *testing.T) {
	plugins := collectPluginInventory(t.TempDir(), fakePluginsForSDK{})
	if len(plugins) != 1 {
		t.Fatalf("plugins = %d, want 1", len(plugins))
	}
	p := plugins[0]
	if p.SDKVersion != sdk.SDKVersion {
		t.Errorf("sdk_version = %d, want %d", p.SDKVersion, sdk.SDKVersion)
	}
	if p.Capabilities == nil || p.Capabilities.Name != "sample.cap" || p.Capabilities.RiskLevel != sdk.RiskLevelLow || !p.Capabilities.ReadOnly {
		t.Errorf("capabilities = %+v", p.Capabilities)
	}
	if p.NegotiatedSDKVersion != 0 {
		t.Errorf("negotiated_sdk_version should default to 0 before any connection, got %d", p.NegotiatedSDKVersion)
	}
}

// TestCollectPluginInventory_LegacyPassthrough 旧快照（无能力声明）字段缺省，
// 不影响清单生成（absent-field default）。
func TestCollectPluginInventory_LegacyPassthrough(t *testing.T) {
	controller := legacyPluginsStub{}
	plugins := collectPluginInventory(t.TempDir(), controller)
	if len(plugins) != 1 {
		t.Fatalf("plugins = %d, want 1", len(plugins))
	}
	if plugins[0].SDKVersion != 0 || plugins[0].Capabilities != nil {
		t.Errorf("legacy snapshot should carry no sdk fields, got %+v", plugins[0])
	}
}

type legacyPluginsStub struct{}

func (legacyPluginsStub) Snapshot() []plugin.Status {
	return []plugin.Status{{Name: "old", Version: "0.9", Status: "idle", Enabled: true}}
}
func (legacyPluginsStub) RunNow(string) error           { return nil }
func (legacyPluginsStub) StopNow(string) error          { return nil }
func (legacyPluginsStub) SetEnabled(string, bool) error { return nil }
func (legacyPluginsStub) Reload(string) error           { return nil }

// TestInventoryMergesNegotiatedSDKVersion 跨模块端到端：真实 sdk.Client 对
// 真实 dc.Server 完成 SDK 握手后，清单应合并出 negotiated_sdk_version。
func TestInventoryMergesNegotiatedSDKVersion(t *testing.T) {
	// 短路径临时目录：macOS unix socket sun_path 限制。
	dir, err := os.MkdirTemp("", "sdkmerge")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")

	server := dc.NewServer(sock, logx.Nop(), nopReporter{})
	if err := server.Start(); err != nil {
		t.Fatalf("start datachan server: %v", err)
	}
	defer server.Stop()

	// 用真实 SDK 客户端握手并推送一条数据。
	orig := sdk.SocketPath
	sdk.SocketPath = sock
	defer func() { sdk.SocketPath = orig }()
	client := sdk.NewClient()
	defer func() { _ = client.Close() }()
	if err := client.PushBatch("sample", [][]byte{[]byte("x")}); err != nil {
		t.Fatalf("push: %v", err)
	}

	// 等服务端完成登记。
	deadline := time.Now().Add(2 * time.Second)
	for {
		if regs := server.SDKRegistrations(); len(regs) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("server did not record registration in time")
		}
		time.Sleep(10 * time.Millisecond)
	}

	plugins := collectPluginInventory(t.TempDir(), fakePluginsForSDK{})
	mergeSDKRegistrations(plugins, server)
	if plugins[0].NegotiatedSDKVersion != sdk.SDKVersion {
		t.Errorf("negotiated_sdk_version = %d, want %d", plugins[0].NegotiatedSDKVersion, sdk.SDKVersion)
	}
	// 未握手的插件保持 0。
	plugins = append(plugins, InventoryPlugin{Name: "no-conn"})
	mergeSDKRegistrations(plugins, server)
	if plugins[1].NegotiatedSDKVersion != 0 {
		t.Errorf("un-connected plugin negotiated = %d, want 0", plugins[1].NegotiatedSDKVersion)
	}
}

// TestMergeSDKRegistrations_NilServerNoop socket 未启动（server=nil）时合并
// 是 no-op，不影响清单主链路。
func TestMergeSDKRegistrations_NilServerNoop(t *testing.T) {
	plugins := []InventoryPlugin{{Name: "sample"}}
	mergeSDKRegistrations(plugins, nil)
	if plugins[0].NegotiatedSDKVersion != 0 {
		t.Errorf("negotiated = %d, want 0", plugins[0].NegotiatedSDKVersion)
	}
}

// nopReporter 是丢弃型 Reporter。
type nopReporter struct{}

func (nopReporter) Report([]byte, uint64) error { return nil }
