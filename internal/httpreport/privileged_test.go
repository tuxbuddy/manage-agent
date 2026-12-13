package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// ---------------------------------------------------------------------------
// 特权面白名单匹配（issue #5）
// ---------------------------------------------------------------------------

func TestCheckHostCommand(t *testing.T) {
	// 与生产路径一致：完整白名单 = 内置只读诊断 + command_host_allow 扩展。
	allow := append(append([]string{}, defaultHostCommandPatterns...),
		"tail -n * /var/log/*", "systemctl status *")
	deny := []string{"cat /var/log/*"}

	cases := []struct {
		name    string
		line    string
		allowed bool
	}{
		{"builtin df", "df -h", true},
		{"builtin df with mountpoint", "df -h /var", true},
		{"builtin journalctl unit", "journalctl -u nginx --since today", true},
		{"builtin bare uptime", "uptime", true},
		{"extra pattern tail", "tail -n 200 /var/log/messages", true},
		{"extra pattern systemctl", "systemctl status sshd", true},

		// 任意 shell 字符串必须被拒：管道 / 顺序执行 / 命令替换 / 重定向
		// 都是多 token 形态，无法命中白名单。
		{"pipe chain", "dmesg | grep -i fail", false},
		{"semicolon chain", "df; chmod 777 /etc/shadow", false},
		{"command substitution", "cat $(find / -name shadow)", false},
		{"redirection", "df > /etc/passwd", false},
		{"and chain", "uptime && reboot", false},
		{"unknown command", "tcpdump -i eth0", false},
		{"token count mismatch", "df -h /extra /more", false},

		// deny 优先于白名单与扩展。
		{"deny wins", "cat /var/log/messages", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := checkHostCommand(tc.line, allow, deny)
			if d.Allowed != tc.allowed {
				t.Fatalf("checkHostCommand(%q) = %+v, want allowed=%v", tc.line, d, tc.allowed)
			}
			if !tc.allowed && d.Reason == "" {
				t.Fatalf("denial must carry a reason")
			}
		})
	}
}

func TestCheckHostCommandEmptyLine(t *testing.T) {
	if d := checkHostCommand("   ", nil, nil); d.Allowed {
		t.Fatalf("empty command must be denied: %+v", d)
	}
}

// TestCommandWorker_HostPlaneWhitelist 验收：特权执行只接受白名单内的
// 命令；白名单外的命令以结构化 denied 回执且不会真正启动进程。
func TestCommandWorker_HostPlaneWhitelist(t *testing.T) {
	var report CommandReport
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/command-tasks/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "mat_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.SetAgentToken("mat_test")
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "/host",
		[]string{"echo-from-whitelist"}, nil, nil, nil, logx.Nop())

	// 白名单外：结构化拒绝，且绝无 chroot 启动。
	worker.process(context.Background(), CommandTask{
		ActionID: 1, CommandLine: "useradd backdoor", TimeoutSec: 5,
	})
	if report.Status != ReportStatusDenied {
		t.Fatalf("status=%q want denied", report.Status)
	}
	if !strings.Contains(report.Error, "DENIED_BY_HOST_WHITELIST") {
		t.Fatalf("error=%q", report.Error)
	}

	// 白名单内：通过特权面闸门（chroot 在测试环境不可用，执行本身会
	// failed，但绝不能是 denied——denied 即白名单误拒）。
	report = CommandReport{}
	worker.process(context.Background(), CommandTask{
		ActionID: 2, CommandLine: "echo-from-whitelist", TimeoutSec: 5,
	})
	if report.Status == ReportStatusDenied {
		t.Fatalf("whitelisted command must pass the gate: %+v", report)
	}

	// 内置只读诊断集合默认放行（同样只断言闸门，不断言 chroot 执行结果）。
	report = CommandReport{}
	worker.process(context.Background(), CommandTask{
		ActionID: 3, CommandLine: "df -h", TimeoutSec: 5,
	})
	if report.Status == ReportStatusDenied {
		t.Fatalf("built-in diagnostic must pass the gate: %+v", report)
	}
}

// TestPluginControllerSurfaceCannotExecuteCommands 验收：采集面被攻破
// ⇒ 无法获得宿主机特权。结构化保证：插件控制接口（采集面唯一的管理
// 入口）只暴露生命周期操作；给它新增任何执行类方法都会让本测试失败，
// 防止采集面意外获得命令执行能力。
func TestPluginControllerSurfaceCannotExecuteCommands(t *testing.T) {
	allowed := map[string]bool{
		"Snapshot":   true, // 只读快照
		"RunNow":     true, // 运行已登记插件（exec_path 来自本地配置文件）
		"StopNow":    true,
		"SetEnabled": true,
	}
	typ := reflect.TypeOf((*PluginController)(nil)).Elem()
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		if !allowed[name] {
			t.Fatalf("PluginController gained method %q; the collection plane must never gain a command-execution entry point", name)
		}
	}
}
