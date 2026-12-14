package httpreport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/config"
)

// issueTestCert 生成自签发的客户端证书对，供「注册响应携带签发证书」场景使用。
func issueTestCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "agent-issued"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// registerOK 构造注册成功响应（可选携带签发的客户端证书）。
func registerOK(agentID uint64, token string, certPEM, keyPEM []byte) string {
	data := map[string]any{
		"agent":       map[string]any{"id": agentID},
		"agent_token": token,
	}
	if len(certPEM) > 0 {
		data["client_cert_pem"] = string(certPEM)
		data["client_key_pem"] = string(keyPEM)
	}
	raw, _ := json.Marshal(map[string]any{"code": 0, "data": data})
	return string(raw)
}

// waitFor 轮询条件，避免依赖固定 sleep（心跳/后台注册的到达顺序不作假设）。
func waitForSignal(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", msg)
}

// TestNeedIssuedCertificate 固化 #67 的换证书判定表：state 完整时只有显式
// 声明控制面做 mTLS 签发且本地无证书才重注册，register_token 不参与判定。
func TestNeedIssuedCertificate(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.ControlPlaneConfig
		want bool
	}{
		{
			name: "仅配共享 register_token 不触发换证书重注册（#67 主场景）",
			cfg:  config.ControlPlaneConfig{RegisterToken: "shared_mrt"},
			want: false,
		},
		{
			name: "空配置不触发",
			cfg:  config.ControlPlaneConfig{},
			want: false,
		},
		{
			name: "声明 mTLS 签发且本地无证书 → 换证书重注册",
			cfg:  config.ControlPlaneConfig{ClientCertIssuer: "manage-service"},
			want: true,
		},
		{
			name: "已持有客户端证书不再重注册",
			cfg: config.ControlPlaneConfig{
				ClientCertIssuer: "manage-service",
				ClientCertFile:   "/opt/manage-agent/data/client.crt",
			},
			want: false,
		},
		{
			name: "issuer 为空白字符视为未配置",
			cfg:  config.ControlPlaneConfig{ClientCertIssuer: "   "},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := needIssuedCertificate(tc.cfg); got != tc.want {
				t.Fatalf("needIssuedCertificate(%+v) = %v, want %v", tc.cfg, got, tc.want)
			}
		})
	}
}

// TestRegisterLogSampled 固化退避日志采样（#67 顺带项）：早期档位逐档打，
// 长退避期每 4 档打一条，永久失败不再按轮刷屏。
func TestRegisterLogSampled(t *testing.T) {
	var logged, total int
	for attempt := 1; attempt <= 40; attempt++ {
		total++
		if registerLogSampled(attempt) {
			logged++
		}
	}
	// 1..8 全打（8 条）；9..40 中 attempt%4==0 打（12,16,...,40 共 8 条）。
	if logged != 16 {
		t.Fatalf("logged = %d, want 16", logged)
	}
	if logged >= total {
		t.Fatalf("no sampling applied: logged=%d total=%d", logged, total)
	}
	if !registerLogSampled(1) || !registerLogSampled(8) || !registerLogSampled(12) {
		t.Fatal("expected early/every-4th attempts to be logged")
	}
	if registerLogSampled(9) || registerLogSampled(10) || registerLogSampled(11) {
		t.Fatal("expected off-tier attempts to be sampled out")
	}
}

// TestRunRegisterDecision 用真 Run 跑 #67 的复现/恢复场景（表驱动）：
//
//	(a) state 完整 + register_token + release（不配 issuer）→ 心跳立即启动、零注册调用；
//	(b) state 完整 + client_cert_issuer → 换证书重注册仍生效（证书落盘、state 更新）；
//	(c) 无 state（新装）→ 正常阻塞注册，注册成功后才心跳；
//	(d) state 完整 + issuer + 注册 403（共享令牌被禁用）→ 不死锁：
//	    沿用 state 身份心跳，注册仅后台重试。
func TestRunRegisterDecision(t *testing.T) {
	certPEM, keyPEM := issueTestCert(t)
	const (
		stateID    = uint64(21)
		stateToken = "mat_state"
	)
	sharedDisabled := `{"code":1003,"message":"403 shared register token is disabled; use a one-time register token"}`

	cases := []struct {
		name string
		// state 为 nil 表示新装（无 state 文件）。
		state             *State
		registerToken     string
		clientCertIssuer  string
		registerStatus    int
		registerBody      string
		wantRegisterMin   int64
		wantRegisterMax   int64  // -1 表示不设上限
		wantHeartbeatAuth string // "" 表示不校验令牌
		wantCertFile      bool
		wantStateToken    string // "" 表示不校验 state 令牌
	}{
		{
			name:              "a-release state完整配register_token不重注册",
			state:             &State{AgentID: stateID, AgentToken: stateToken},
			registerToken:     "shared_mrt",
			registerStatus:    http.StatusForbidden,
			registerBody:      sharedDisabled,
			wantRegisterMin:   0,
			wantRegisterMax:   0,
			wantHeartbeatAuth: stateToken,
		},
		{
			name:              "b-state完整配client_cert_issuer换证书重注册",
			state:             &State{AgentID: stateID, AgentToken: stateToken},
			registerToken:     "mrt_onetime",
			clientCertIssuer:  "manage-service",
			registerStatus:    http.StatusOK,
			registerBody:      registerOK(stateID, "mat_issued", certPEM, keyPEM),
			wantRegisterMin:   1,
			wantRegisterMax:   1,
			wantHeartbeatAuth: "", // 注册与首个心跳并发，令牌可能仍是旧的
			wantCertFile:      true,
			wantStateToken:    "mat_issued",
		},
		{
			name:              "c-无state新装正常注册",
			state:             nil,
			registerToken:     "mrt_onetime",
			registerStatus:    http.StatusOK,
			registerBody:      registerOK(7, "mat_issued", nil, nil),
			wantRegisterMin:   1,
			wantRegisterMax:   1,
			wantHeartbeatAuth: "mat_issued",
		},
		{
			name:              "d-注册403共享令牌禁用不阻塞心跳",
			state:             &State{AgentID: stateID, AgentToken: stateToken},
			registerToken:     "shared_mrt",
			clientCertIssuer:  "manage-service",
			registerStatus:    http.StatusForbidden,
			registerBody:      sharedDisabled,
			wantRegisterMin:   1, // 后台至少尝试过一次
			wantRegisterMax:   -1,
			wantHeartbeatAuth: stateToken, // 沿用 state 身份继续上报
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			statePath := filepath.Join(dataDir, "http-agent-state.json")
			if tc.state != nil {
				if err := saveState(statePath, *tc.state); err != nil {
					t.Fatalf("write state: %v", err)
				}
			}

			var (
				registerCalls     atomic.Int64
				heartbeatCalls    atomic.Int64
				lastHeartbeatAuth atomic.Value // string
			)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/register"):
					registerCalls.Add(1)
					w.WriteHeader(tc.registerStatus)
					_, _ = w.Write([]byte(tc.registerBody))
				case strings.HasSuffix(r.URL.Path, "/heartbeat"):
					heartbeatCalls.Add(1)
					lastHeartbeatAuth.Store(r.Header.Get("X-Agent-Token"))
					_, _ = w.Write([]byte(`{"code":0,"data":{"agent":{"id":21}}}`))
				case strings.Contains(r.URL.Path, "/repository-configs"):
					_, _ = w.Write([]byte(`{"code":0,"data":{"list":[]}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			cfg := config.ControlPlaneConfig{
				BaseURL:              server.URL,
				RegisterToken:        tc.registerToken,
				ClientCertIssuer:     tc.clientCertIssuer,
				PluginSocket:         filepath.Join(dataDir, "chan.sock"),
				HeartbeatIntervalSec: 60,
			}
			quit := make(chan struct{})
			runDone := make(chan error, 1)
			go func() {
				runDone <- Run(quit, cfg, &config.Config{}, dataDir, "test", logx.Nop(), nil, nil)
			}()

			// 心跳是启动存活的第一信号：#67 的死锁表现就是它永远不发生。
			waitForSignal(t, func() bool { return heartbeatCalls.Load() >= 1 }, "heartbeat never started")

			gotRegister := registerCalls.Load()
			if tc.wantRegisterMax == 0 && gotRegister != 0 {
				t.Fatalf("register called %d times, want 0 (state complete, release mode)", gotRegister)
			}
			if tc.wantRegisterMin > 0 {
				waitForSignal(t, func() bool { return registerCalls.Load() >= tc.wantRegisterMin },
					"register never attempted")
			}
			if tc.wantRegisterMax > 0 {
				if got := registerCalls.Load(); got > tc.wantRegisterMax {
					t.Fatalf("register called %d times, want <= %d", got, tc.wantRegisterMax)
				}
			}
			if tc.wantHeartbeatAuth != "" {
				if got, _ := lastHeartbeatAuth.Load().(string); got != tc.wantHeartbeatAuth {
					t.Fatalf("heartbeat auth = %q, want %q", got, tc.wantHeartbeatAuth)
				}
			}
			if tc.wantCertFile {
				certPath := filepath.Join(dataDir, "client.crt")
				keyPath := filepath.Join(dataDir, "client.key")
				waitForSignal(t, func() bool {
					_, cErr := os.Stat(certPath)
					_, kErr := os.Stat(keyPath)
					return cErr == nil && kErr == nil
				}, "issued client certificate never landed on disk")
			}
			if tc.wantStateToken != "" {
				waitForSignal(t, func() bool {
					st, err := loadState(statePath)
					return err == nil && st != nil && st.AgentToken == tc.wantStateToken
				}, "state agent_token never updated to issued token")
			}

			close(quit)
			select {
			case err := <-runDone:
				if err != nil {
					t.Fatalf("Run returned error: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("Run did not stop after quit")
			}
		})
	}
}

// TestRegisterWithBackoffPermanentErrorOnce 确认注册令牌缺失是永久错误：
// 不退避重试、直接返回，避免新装缺配置时空转（#67 修复不动这条语义）。
func TestRegisterWithBackoffPermanentErrorOnce(t *testing.T) {
	calls := 0
	quit := make(chan struct{})
	stopped, err := registerWithBackoff(quit, func() error {
		calls++
		return fmt.Errorf("control_plane.%s for first registration", errRegisterTokenAbsent)
	}, logx.Nop())
	if stopped {
		t.Fatal("unexpected stopped=true")
	}
	if err == nil || !strings.Contains(err.Error(), errRegisterTokenAbsent) {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("register called %d times, want 1 (permanent error must not back off)", calls)
	}
}

// TestRun_HeartbeatNotBlockedByRejectedRegister 是 manage-agent#67 的回归
// （源自 PR #68，按 #67 修复方向 1 调整触发条件）：合法身份 + 声明 mTLS 签发 +
// 控制面拒绝注册（release 模式 onetime-only 403）时，补注册（换证书）不得阻塞
// 身份恢复与心跳——旧实现把 registerWithBackoff 阻塞在心跳之前，agent 重启即
// 卡死：last_seen 冻结、节点静默 offline（自升级/事件补报是独立协程，反而不受
// 影响）。未声明 client_cert_issuer 时（仅配 register_token）补注册根本不触发，
// 由 TestRunRegisterDecision 场景 a 断言零注册调用。
func TestRun_HeartbeatNotBlockedByRejectedRegister(t *testing.T) {
	var mu sync.Mutex
	var heartbeats, registers int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/agents/register"):
			mu.Lock()
			registers++
			mu.Unlock()
			// 复刻 release 模式控制面的拒绝文案（RequireAgentAuth onetime-only 分支）。
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("{\"code\":1003,\"data\":null,\"message\":\"shared register token is disabled; use a one-time register token\"}"))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			mu.Lock()
			heartbeats++
			mu.Unlock()
			_, _ = w.Write([]byte("{\"code\":0,\"message\":\"success\"}"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	statePath := filepath.Join(dataDir, "http-agent-state.json")
	if err := os.WriteFile(statePath, []byte("{\"agent_id\":21,\"agent_token\":\"tok_existing\"}"), 0o600); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	cfg := config.ControlPlaneConfig{
		Enabled:              true,
		BaseURL:              srv.URL,
		RegisterToken:        "shared-token-under-onetime-only",
		ClientCertIssuer:     "manage-service", // 声明控制面做 mTLS 签发 → 触发补注册
		StateFile:            statePath,
		HeartbeatIntervalSec: 1,
		PluginSocket:         filepath.Join(dataDir, "chan.sock"),
	}

	quit := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(quit, cfg, nil, dataDir, "test", logx.Nop(), nil, nil)
	}()

	// 心跳必须在数秒内到达：旧实现会卡在注册退避里，永远走不到 heartbeat()。
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		hb, reg := heartbeats, registers
		mu.Unlock()
		if hb > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeat never arrived within 5s (register attempts=%d) — #67 deadlock reproduced", reg)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 补注册仍在后台进行（换证书的急取语义保留在后台路径）。
	regDeadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		reg := registers
		mu.Unlock()
		if reg > 0 {
			break
		}
		if time.Now().After(regDeadline) {
			t.Fatalf("background register was never attempted (heartbeat=%d)", heartbeats)
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	t.Logf("heartbeat=%d registerAttempts=%d (register rejected, heartbeat unaffected)", heartbeats, registers)
	mu.Unlock()

	close(quit)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after quit")
	}
}
