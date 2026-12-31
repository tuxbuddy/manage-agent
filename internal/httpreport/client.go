// Package httpreport 实现 agent 的 HTTP 控制面通道：
// 注册（一次性注册令牌）→ 心跳 → 拉取仓库配置 → 落盘/刷新 → ack。
package httpreport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oekit/pkg/httpjson"

	"github.com/oekit/pkg/stringx"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

const requestTimeout = 30 * time.Second

// terminalLongPollTimeout 终端长轮询专用客户端超时（#115）：服务端 hold
// wait_ms=20000，共享 30s 客户端超时太紧，长轮询单独放宽到 ~35s。
const terminalLongPollTimeout = 35 * time.Second

// Client 是 manage-service 的 HTTP 客户端。
type Client struct {
	baseURL string
	http    *http.Client
	// transfer 用于大文件上传/下载：不带整体超时，仅受请求 ctx 约束，
	// 避免 30s 请求超时掐断慢速链路上的物料传输。
	transfer  *http.Client
	transport *switchingTransport

	// longPoll 与 http 共享连接池/传输层，仅超时更长（#115 终端长轮询）。
	longPoll *http.Client

	// tokenMu 保护 agentToken：重注册会更新令牌，而心跳/指标/命令等
	// goroutine 并发读它，直接读写 string 头是数据竞争。
	tokenMu    sync.RWMutex
	agentToken string

	// terminalEnabled 是 enable_terminal 的实际生效状态（#115），随心跳
	// 上报（terminal_enabled 字段，manage-service#96 消费）。
	terminalEnabled atomic.Bool

	// fileManagerEnabled 是 enable_file_manager 的实际生效状态，随心跳上报
	// （file_manager_enabled 字段；未上报该字段的旧 agent 视为不支持）。
	fileManagerEnabled atomic.Bool

	// crlETag / crlLastModified 是 CRL 条件请求验证器（#122：CRL 很少变化，
	// 此前每 30s 固定全量下载最大 1MB 且无抖动）。仅 CRL 刷新 goroutine
	// 读写，无需加锁。
	crlETag         string
	crlLastModified string

	// reach 是控制面可达性回调（#43 离线探测）。
	reach reachability
}

// NewClient 按配置构造客户端；支持 CA 校验、客户端证书（mTLS）与跳过校验。
func NewClient(cfg config.ControlPlaneConfig) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("control_plane.base_url must be a valid http(s) URL")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // 显式配置项
	if caFile := strings.TrimSpace(cfg.CAFile); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read control_plane.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("control_plane.ca_file contains no certificate")
		}
		tlsConfig.RootCAs = pool
	}
	certFile := strings.TrimSpace(cfg.ClientCertFile)
	keyFile := strings.TrimSpace(cfg.ClientKeyFile)
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("control_plane.client_cert_file and client_key_file must both be set")
		}
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := newSwitchingTransport(tlsConfig)
	return &Client{
		baseURL:    baseURL,
		http:       &http.Client{Timeout: requestTimeout, Transport: transport},
		transfer:   &http.Client{Transport: transport},
		longPoll:   &http.Client{Timeout: terminalLongPollTimeout, Transport: transport},
		transport:  transport,
		agentToken: strings.TrimSpace(cfg.AgentToken),
	}, nil
}

// SetTerminalEnabled 更新 enable_terminal 的实际生效状态（随心跳上报）。
func (c *Client) SetTerminalEnabled(enabled bool) {
	c.terminalEnabled.Store(enabled)
}

// SetFileManagerEnabled 更新文件管理 worker 的实际生效状态（随心跳上报）。
func (c *Client) SetFileManagerEnabled(enabled bool) {
	c.fileManagerEnabled.Store(enabled)
}

// switchingTransport 是稳定外壳 + 可原子替换的底层 *http.Transport。
//
// 重注册会更新客户端证书/CA（SetClientCertificate / SetRootCA），此时
// http.Client.Transport 字段不能在并发请求进行中被直接改写——net/http
// 的 Client.send 会读取该字段，与写入构成数据竞争（go test -race 会抓到）。
// 这里让 http.Client 持有的 RoundTripper 指针从创建起保持稳定，只在其
// 内部用锁替换底层 Transport；在途请求继续跑在旧 Transport 上直至完成，
// 新请求立即走新证书。
type switchingTransport struct {
	mu        sync.RWMutex
	current   *http.Transport
	tlsConfig *tls.Config
}

func newSwitchingTransport(tlsConfig *tls.Config) *switchingTransport {
	return &switchingTransport{
		current:   newTransport(tlsConfig),
		tlsConfig: tlsConfig,
	}
}

func (t *switchingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.RLock()
	rt := t.current
	t.mu.RUnlock()
	return rt.RoundTrip(req)
}

// CloseIdleConnections 关闭当前底层 Transport 的空闲连接。
func (t *switchingTransport) CloseIdleConnections() {
	t.mu.RLock()
	rt := t.current
	t.mu.RUnlock()
	if rt != nil {
		rt.CloseIdleConnections()
	}
}

func (t *switchingTransport) cloneTLSConfig() *tls.Config {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.tlsConfig.Clone()
}

func (t *switchingTransport) replace(tlsConfig *tls.Config) {
	t.mu.Lock()
	old := t.current
	t.tlsConfig = tlsConfig
	t.current = newTransport(tlsConfig)
	t.mu.Unlock()
	// 旧 Transport 的空闲连接（含旧证书的 TLS 会话）不会立即被服务端关闭，主动回收。
	if old != nil {
		old.CloseIdleConnections()
	}
}

// newTransport 构造共享 Transport：控制面并发环（心跳/命令/ops/指标/清单/插件数据）
// 都打向同一个 host，默认 MaxIdleConnsPerHost=2 会导致连接频繁重建（TLS 每两次请求
// 就要重新握手），这里显式放大并设置空闲连接回收。
func newTransport(tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig:       tlsConfig,
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// SetAgentToken 更新 per-agent 接入令牌。
func (c *Client) SetAgentToken(token string) {
	c.tokenMu.Lock()
	c.agentToken = strings.TrimSpace(token)
	c.tokenMu.Unlock()
}

// reachMu 保护 reachHook：重注册会换令牌，心跳/轮询 goroutine 并发读。
type reachability struct {
	mu   sync.RWMutex
	hook func(reachable bool)
}

// SetReachabilityHook 注册控制面可达性回调（#43 离线探测）。
// 判定语义：收到 HTTP 响应 = 可达（401/业务错误不算离线），
// 传输层错误（连接拒绝/超时/DNS）= 不可达。nil 解除回调。
func (c *Client) SetReachabilityHook(fn func(reachable bool)) {
	c.reach.mu.Lock()
	c.reach.hook = fn
	c.reach.mu.Unlock()
}

// recordReach 上报一次可达性观测（内部单点，所有控制面请求经过）。
func (c *Client) recordReach(reachable bool) {
	c.reach.mu.RLock()
	fn := c.reach.hook
	c.reach.mu.RUnlock()
	if fn != nil {
		fn(reachable)
	}
}

func (c *Client) agentTokenValue() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.agentToken
}

// SetClientCertificate 安装服务端签发的客户端证书（mTLS）。
func (c *Client) SetClientCertificate(certPEM, keyPEM []byte) error {
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse issued client certificate: %w", err)
	}
	cfg := c.transport.cloneTLSConfig()
	cfg.Certificates = []tls.Certificate{certificate}
	c.transport.replace(cfg)
	return nil
}

// SetRootCA 用服务端下发的 CA 更新信任链。
func (c *Client) SetRootCA(caPEM []byte) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("issued CA contains no certificate")
	}
	cfg := c.transport.cloneTLSConfig()
	cfg.RootCAs = pool
	c.transport.replace(cfg)
	return nil
}

// Identity 是注册时上报的节点身份。
type Identity struct {
	AgentUUID   string `json:"agent_uuid"`
	Hostname    string `json:"hostname"`
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	OSName      string `json:"os_name"`
	OSFamily    string `json:"os_family"`
	OSVersionID string `json:"os_version_id"`
	// OSKernel 是宿主内核版本（容器内 /proc/sys/kernel/osrelease 即宿主内核）。
	OSKernel string `json:"os_kernel"`
	// ServerSubType 是设备类型：physical / virtual / unknown，控制台据此统计物理机与虚拟机。
	ServerSubType string `json:"server_sub_type"`
	Arch          string `json:"arch"`
	AgentVersion  string `json:"agent_version"`
}

// RegisterResult 是注册响应中的节点 ID、接入令牌与（可选的）客户端证书。
type RegisterResult struct {
	AgentID       uint64
	AgentToken    string
	ClientCertPEM []byte
	ClientKeyPEM  []byte
	CACertPEM     []byte
}

// Register 注册节点；注册令牌同时放在 X-Register-Token 与 X-Agent-Token 上，
// 兼容一次性令牌与服务端共享令牌两种模式。
func (c *Client) Register(ctx context.Context, identity Identity, registerToken string) (*RegisterResult, error) {
	headers := make(map[string]string)
	if token := strings.TrimSpace(registerToken); token != "" {
		headers["X-Register-Token"] = token
		headers["X-Agent-Token"] = token
	}
	var payload struct {
		Agent struct {
			ID uint64 `json:"id"`
		} `json:"agent"`
		AgentToken    string `json:"agent_token"`
		ClientCertPEM string `json:"client_cert_pem"`
		ClientKeyPEM  string `json:"client_key_pem"`
		CACertPEM     string `json:"ca_cert_pem"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/agents/register", identity, headers, &payload); err != nil {
		return nil, err
	}
	if payload.Agent.ID == 0 || payload.AgentToken == "" {
		return nil, errors.New("register response is missing agent_id or agent_token")
	}
	c.SetAgentToken(payload.AgentToken)
	return &RegisterResult{
		AgentID:       payload.Agent.ID,
		AgentToken:    payload.AgentToken,
		ClientCertPEM: []byte(payload.ClientCertPEM),
		ClientKeyPEM:  []byte(payload.ClientKeyPEM),
		CACertPEM:     []byte(payload.CACertPEM),
	}, nil
}

// RelayCertificateBundle 是控制面为中继节点签发的证书包（仅所属 agent 可拉取）。
type RelayCertificateBundle struct {
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	NodeID      string    `json:"node_id"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	CAPEM       string    `json:"ca_cert_pem"`
	CertPEM     string    `json:"cert_pem"`
	KeyPEM      string    `json:"key_pem"`
	CRLPEM      string    `json:"crl_pem"`
}

// RelayCertificate 拉取指定中继证书包（manage-service#81）。
func (c *Client) RelayCertificate(ctx context.Context, agentID, certID uint64) (*RelayCertificateBundle, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/relay-certificates/%d", agentID, certID)
	var bundle RelayCertificateBundle
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &bundle); err != nil {
		return nil, err
	}
	if bundle.CertPEM == "" || bundle.KeyPEM == "" || bundle.CAPEM == "" {
		return nil, errors.New("relay certificate bundle is incomplete")
	}
	return &bundle, nil
}

// FetchCRL 拉取公开的 agent CA CRL（/api/v1/agent-ca/crl，返回原始 PEM 而非
// JSON envelope；中继证书与 agent 客户端证书共用同一 CA/CRL）。
func (c *Client) FetchCRL(ctx context.Context) ([]byte, error) {
	body, _, err := c.FetchCRLIfModified(ctx)
	return body, err
}

// FetchCRLIfModified 是带条件请求头的 CRL 拉取：304 时返回
// (nil, true, nil)——内容未变化，无需写盘、无需触发 relay 重载。
// 200 时记录 ETag / Last-Modified 供下一轮使用；控制面不支持条件请求时
// 行为与无条件 GET 一致。
func (c *Client) FetchCRLIfModified(ctx context.Context) ([]byte, bool, error) {
	resp, err := httpjson.DoRaw(ctx, c.http, httpjson.Request{
		Method: http.MethodGet,
		URL:    c.baseURL + "/api/v1/agent-ca/crl",
		Header: func(h http.Header) {
			if c.agentTokenValue() != "" {
				h.Set("X-Agent-Token", c.agentTokenValue())
			}
			if c.crlETag != "" {
				h.Set("If-None-Match", c.crlETag)
			}
			if c.crlLastModified != "" {
				h.Set("If-Modified-Since", c.crlLastModified)
			}
		},
	}, 1<<20)
	if err != nil {
		c.recordReach(false)
		return nil, false, err
	}
	c.recordReach(true)
	if resp.StatusCode == http.StatusNotModified {
		return nil, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		// 错误体是控制面 JSON envelope，含每次请求都会变化的 trace_id；
		// 只保留稳定的 code/message，调用方（CRL 刷新循环）才能按错误内容
		// 去重告警，不会因 trace_id 变化每 30s 刷屏。
		var env envelope
		if len(resp.Body) > 0 && json.Unmarshal(resp.Body, &env) == nil && env.Message != "" {
			return nil, false, fmt.Errorf("fetch CRL: HTTP %d: %s", resp.StatusCode, env.Message)
		}
		return nil, false, fmt.Errorf("fetch CRL: HTTP %d: %s", resp.StatusCode, truncate(string(resp.Body), 200))
	}
	if len(bytes.TrimSpace(resp.Body)) == 0 {
		return nil, false, errors.New("fetch CRL: empty response")
	}
	// 记录验证器（服务端给哪个用哪个；都没有时条件请求退化为全量）。
	if v := resp.Header.Get("ETag"); v != "" {
		c.crlETag = v
	}
	if v := resp.Header.Get("Last-Modified"); v != "" {
		c.crlLastModified = v
	}
	return resp.Body, false, nil
}

// Heartbeat 刷新节点心跳。
//
// 心跳体除 agent_version 外，还携带 heartbeat.FieldsForAgent 的观测块
// （#42 的 persistence_stats、#43 的 edge 离线窗口）：JSON 多余字段对
// 服务端绑定（仅 agent_id/agent_version）向前兼容，控制面后续按需消费。
func (c *Client) Heartbeat(ctx context.Context, agentID uint64, agentVersion string) error {
	path := fmt.Sprintf("/api/v1/agents/%d/heartbeat", agentID)
	body := map[string]any{
		"agent_version":        agentVersion,
		"terminal_enabled":     c.terminalEnabled.Load(),    // #115，manage-service#96 消费
		"file_manager_enabled": c.fileManagerEnabled.Load(), // 文件管理只读能力位
	}
	for k, v := range heartbeat.FieldsForAgent(agentID) {
		body[k] = v
	}
	return c.call(ctx, http.MethodPost, path, body, nil, nil)
}

// RepositoryConfigItem 是控制面下发的仓库期望状态。
type RepositoryConfigItem struct {
	DistributionID uint64      `json:"distribution_id"`
	RepositoryID   uint64      `json:"repository_id"`
	RepositoryName string      `json:"repository_name"`
	PackageFormat  string      `json:"package_format"`
	Revision       string      `json:"revision"`
	Status         string      `json:"status"`
	Message        string      `json:"message"`
	Config         *NodeConfig `json:"config"`
	Error          string      `json:"error"`
}

// NodeConfig 是按格式渲染的节点配置。
type NodeConfig struct {
	PackageFormat string           `json:"package_format"`
	Revision      string           `json:"revision"`
	RevisionURL   string           `json:"revision_url"`
	Signed        bool             `json:"signed"`
	Files         []NodeConfigFile `json:"files"`
	Commands      []string         `json:"commands"`
}

// NodeConfigFile 是一个待落盘文件。
type NodeConfigFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode"`
}

// RepositoryConfigs 拉取本节点全部仓库下发记录。
func (c *Client) RepositoryConfigs(ctx context.Context, agentID uint64) ([]RepositoryConfigItem, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/repository-configs", agentID)
	var payload struct {
		List []RepositoryConfigItem `json:"list"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &payload); err != nil {
		return nil, err
	}
	return payload.List, nil
}

// Ack 回报仓库配置应用结果。
func (c *Client) Ack(ctx context.Context, agentID, distributionID uint64, status, message string) error {
	path := fmt.Sprintf("/api/v1/agents/%d/repository-configs/%d/ack", agentID, distributionID)
	return c.call(ctx, http.MethodPost, path, map[string]string{
		"status":  status,
		"message": message,
	}, nil, nil)
}

var errPluginUploadConflict = errors.New("plugin upload rejected: ID already bound to different content or project")

// UploadPluginData 把插件原始（已 zlib 压缩的 PluginData）上报到控制面。
func (c *Client) UploadPluginData(ctx context.Context, agentID uint64, data []byte) error {
	return c.uploadPluginData(ctx, agentID, data, "")
}

func (c *Client) uploadPluginData(ctx context.Context, agentID uint64, data []byte, upload string) (err error) {
	if len(data) == 0 {
		return errors.New("empty plugin payload")
	}
	path := fmt.Sprintf("/api/v1/agents/%d/plugin-data", agentID)
	started := time.Now()
	defer func() {
		metrics.ObserveCP(metrics.CPOp(http.MethodPost, path), time.Since(started), err)
	}()
	resp, err := httpjson.DoRaw(ctx, c.http, httpjson.Request{
		Method: http.MethodPost,
		URL:    c.baseURL + path,
		Body:   data,
		Header: func(h http.Header) {
			h.Set("Content-Type", "application/octet-stream")
			if upload != "" {
				h.Set("X-Manage-Plugin-Upload", upload)
			}
			if c.agentTokenValue() != "" {
				h.Set("X-Agent-Token", c.agentTokenValue())
			}
		},
	}, 1<<20)
	if err != nil {
		c.recordReach(false)
		return err
	}
	c.recordReach(true)
	// A gateway may finish a request with an empty or unrelated 2xx.
	// Only the service's explicit receipt settles a queued event. A zero
	// count is legitimate when the original response was lost after commit.
	var ack struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
		Data    struct {
			OK   bool `json:"ok"`
			Rows *int `json:"rows"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body, &ack); err != nil || ack.Code == nil {
		return fmt.Errorf("upload plugin data: missing receipt (HTTP %d)", resp.StatusCode)
	}
	if upload != "" && resp.StatusCode == http.StatusConflict && *ack.Code == 1005 {
		return errPluginUploadConflict
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || *ack.Code != 0 {
		message := ack.Message
		if message == "" {
			message = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		return fmt.Errorf("upload plugin data: %s", message)
	}
	if !ack.Data.OK || ack.Data.Rows == nil || *ack.Data.Rows < 0 {
		return errors.New("upload plugin data: incomplete receipt")
	}
	return nil
}

// uniqueReceiptObject runs only on service receipts and refusal envelopes.
// encoding/json normally accepts the last value of a duplicate field, also
// for escaped names and case aliases. A retry needs a single decision.
func uniqueReceiptObject(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	keys := make(map[string]bool, 6)
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return false
		}
		key = strings.ToUpper(key)
		if keys[key] {
			return false
		}
		keys[key] = true
		var field json.RawMessage
		if dec.Decode(&field) != nil {
			return false
		}
	}
	// json.Unmarshal has already validated the full envelope.
	end, err := dec.Token()
	return err == nil && end == json.Delim('}')
}

// Some non-metric endpoints accept an empty successful response. Preserve
// their old behavior while requiring an explicit zero on metric receipts.
func (e envelope) statusCode() int {
	if e.Code != nil {
		return *e.Code
	}
	return 0
}

type envelope struct {
	Code    *int            `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// httpStatusError 包装非 2xx/业务错误的响应，携带 HTTP 状态码供调用方
// 细分处理（#115：终端通道按 429 做指数退避）。错误文本与历史格式一致，
// isAuthError 等按字符串匹配的调用方不受影响。
type httpStatusError struct {
	metricRetryAt  time.Time
	heartbeatRetry time.Duration
	status         int
	err            error
}

func (e *httpStatusError) Error() string { return e.err.Error() }

// StatusCode 返回响应的 HTTP 状态码。
func (e *httpStatusError) StatusCode() int { return e.status }

func (c *Client) call(ctx context.Context, method, path string, body any, headers map[string]string,
	out any,
) (err error) {
	return c.callWithClient(c.http, ctx, method, path, body, headers, out)
}

// callWithClient 是 call 的多客户端变体：终端长轮询走超时更长的专用客户端
// （#115），其余参数与行为和 call 完全一致。
func (c *Client) callWithClient(cl *http.Client, ctx context.Context, method, path string, body any,
	headers map[string]string, out any,
) (err error) {
	// 控制面通道的唯一公共出口：请求次数与耗时在这里单点观测，
	// op 由 CPOp 归类为有界枚举（新增端点需在 CPOp 登记）。
	started := time.Now()
	defer func() {
		metrics.ObserveCP(metrics.CPOp(method, path), time.Since(started), err)
	}()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.agentTokenValue() != "" {
		req.Header.Set("X-Agent-Token", c.agentTokenValue())
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if cl == nil {
		cl = c.http
	}
	resp, err := cl.Do(req)
	if err != nil {
		// 传输层失败 = 控制面不可达（#43 离线探测的失败侧信号）。
		c.recordReach(false)
		return err
	}
	// 收到响应即视为可达：401/业务错误是「连得上但被拒」，不算离线。
	c.recordReach(true)
	defer resp.Body.Close()
	const replyLimit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	if err != nil {
		return err
	}
	if len(raw) > replyLimit {
		return fmt.Errorf("%s %s: response exceeds limit (HTTP %d)", method, path, resp.StatusCode)
	}
	var env envelope
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &env); err != nil {
			return fmt.Errorf("%s %s: unexpected response (HTTP %d): %s", method, path, resp.StatusCode,
				truncate(string(raw), 200))
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.statusCode() != 0 {
		message := env.Message
		if message == "" {
			message = resp.Status
		}
		failure := &httpStatusError{status: resp.StatusCode, err: fmt.Errorf("%s %s: %s", method, path, message)}
		// An explicit admission refusal cannot also report a write.
		if resp.StatusCode == http.StatusServiceUnavailable && env.statusCode() == 1007 &&
			(len(env.Data) == 0 || string(env.Data) == "null") && uniqueReceiptObject(raw) {
			failure.metricRetryAt = metricRetryAt(resp, env.statusCode())
			failure.heartbeatRetry = heartbeatRetryAfter(resp, env.statusCode())
		}
		return failure
	}
	if _, strict := out.(*metricReceipt); strict {
		if env.Code == nil {
			return fmt.Errorf("missing metrics response code: %w", io.ErrUnexpectedEOF)
		}
		if len(resp.Header.Values("X-Manage-Ingest")) > 0 || len(resp.Header.Values("X-Manage-Heartbeat")) > 0 ||
			!uniqueReceiptObject(raw) || !uniqueReceiptObject(env.Data) {
			return errors.New("ambiguous metrics acknowledgement")
		}
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

func truncate(value string, max int) string {
	out, _ := stringx.TruncBytes(value, max)
	return out
}
