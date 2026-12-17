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

// TestCheckHostCommandBuiltinForms issue #60：控制面 11 个内置命令渲染后
// 的 argv 形态必须全部通过特权面闸门（Render 对参数值统一加单引号，
// 匹配按去引号后的形态）。表格即跨仓契约——manage-service
// internal/app/command/builtin.go 的渲染结果与此对齐。
func TestCheckHostCommandBuiltinForms(t *testing.T) {
	allow := defaultHostCommandPatterns
	cases := []struct {
		name string
		line string
	}{
		{"ping", "ping -c 4 '10.60.226.43'"},
		{"tail", "tail -n '200' '/var/log/syslog'"},
		{"tail nested dir", "tail -n '100' '/var/log/nginx/access.log'"},
		{"df", "df -h"},
		{"uptime", "uptime"},
		{"free", "free -h"},
		{"hostname", "hostname"},
		{"uname", "uname -a"},
		{"os-release", "head -n 5 /etc/os-release"},
		{"cpu top", "ps aux --sort=-%cpu"},
		{"listening ports", "ss -nutlp"},
		{"ethtool", "ethtool -S 'eth0'"},
		{"auditctl rule", "auditctl -w '/etc/hosts' -p wa -k 'ocm_file_change'"},
		{"auditctl list", "auditctl -l"},
		{"aureport", "aureport -k --start recent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := checkHostCommand(tc.line, allow, nil)
			if !d.Allowed {
				t.Fatalf("builtin form %q must pass the gate, got %+v", tc.line, d)
			}
		})
	}
}

// TestCheckHostCommandNewlineBypass issue #60 复核：换行是 sh 的命令分隔符
// 而 Fields 也按换行切 token——`df -h\nid` 会以 3 token 命中 `df -* *`
// 却执行两条命令。换行/回车一律拒绝（控制面多段命令已拆成单行 action）。
func TestCheckHostCommandNewlineBypass(t *testing.T) {
	allow := defaultHostCommandPatterns
	for _, line := range []string{"df -h\nid", "uptime\rreboot", "df -h\n\nid"} {
		if d := checkHostCommand(line, allow, nil); d.Allowed {
			t.Fatalf("line-break command %q must be denied: %+v", line, d)
		}
	}
}

// TestCheckHostCommandQuoteHandling 引号只影响白名单匹配形态：元字符闸门
// 在原始 token 上执行（引号藏不住 `;$()`），路径穿越 Clean 后前缀不再命中。
func TestCheckHostCommandQuoteHandling(t *testing.T) {
	allow := defaultHostCommandPatterns
	// 引号内的元字符照样拒（闸门扫原始 token）。
	if d := checkHostCommand("ping -c 4 '$(id)'", allow, nil); d.Allowed {
		t.Fatalf("metachar inside quotes must be denied: %+v", d)
	}
	if d := checkHostCommand("tail -n 1 '/var/log/$(reboot)'", allow, nil); d.Allowed {
		t.Fatalf("metachar inside quoted path must be denied: %+v", d)
	}
	// 路径穿越：Clean 出前缀目录即拒。
	if d := checkHostCommand("tail -n 1 /var/log/../../etc/shadow", allow, nil); d.Allowed {
		t.Fatalf("path traversal must be denied: %+v", d)
	}
	// 未闭合引号不做剥离，按原 token 匹配（不放宽）：`'/var/log/x` 不再
	// 具备 /var/log/ 前缀，白名单不命中。
	if d := checkHostCommand("tail -n 1 '/var/log/x", allow, nil); d.Allowed {
		t.Fatalf("unbalanced quote token must be denied: %+v", d)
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
		"Reload":     true, // 仅从本地清单重读并重启目标插件，不执行任意命令
	}
	typ := reflect.TypeOf((*PluginController)(nil)).Elem()
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		if !allowed[name] {
			t.Fatalf("PluginController gained method %q; the collection plane must never gain a command-execution entry point", name)
		}
	}
}
