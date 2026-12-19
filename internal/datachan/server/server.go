package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/oekit/logx"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// 协议格式：
//
//	+----------------------+-----------------------+----------------------+
//	| 插件名 (PluginNameLen) | 数据长度 (DataLenSize) | 数据 (<= MaxMessageLen) |
//	+----------------------+-----------------------+----------------------+
const (
	// PluginNameLen 协议中插件名字段的固定长度，不足部分以 0x00 补齐。
	PluginNameLen = 64
	// DataLenSize 记录后续数据长度的字段长度（大端 uint32，4 字节）。
	DataLenSize = 4
	// MaxMessageLen 单次推送允许的最大数据长度（200KB）。
	MaxMessageLen = 200 * 1024

	// DefaultPluginTaskID 是通过 Unix socket 推送的插件数据上报时使用的默认 task ID。
	//
	// 历史实现：所有插件数据都固定以该 task ID 上报（原为硬编码魔数 10001）。
	// 当前协议未在插件名之外携带 task ID 字段，故仍统一归并到此默认 task；
	// 若后续需要按插件区分来源 task，应扩展协议让插件显式指定 task ID。
	DefaultPluginTaskID = 10001
	// handshakeWriteTimeout 是握手应答的写超时；插件卡死不能拖住 handleConn。
	handshakeWriteTimeout = 3 * time.Second
)

// readDeadlineConfig 承载两类读超时（#122）：
//   - handshake：握手/首帧读超时，连上不发的连接不再永久占住
//     goroutine + fd（首帧之后由 idle 接管）；
//   - idle：空闲连接断开阈值，SDK 正常按采集周期持续发帧，不会命中。
//
// 用原子量而非包级裸变量：测试需要注入短超时，在途 handleConn 并发读
// 裸变量会构成数据竞争。
type readDeadlineConfig struct {
	handshake time.Duration
	idle      time.Duration
}

var readDeadlines atomic.Value // readDeadlineConfig

func init() {
	readDeadlines.Store(readDeadlineConfig{handshake: 10 * time.Second, idle: 10 * time.Minute})
}

// Server 是接收本机插件推送数据的 Unix 域套接字服务器。
// 服务器仅处理本机插件进程的连接，接收到的二进制负载会原样转交给 Reporter。
// Reporter 是插件数据的出站通道：旧 TCP 模式由 data.Reporter 实现，
// HTTP 模式由 httpreport.PluginReporter 实现。
type Reporter interface {
	Report(data []byte, taskID uint64) error
}

type Server struct {
	Path     string
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	log      logx.Logger
	reporter Reporter

	// sdkMu 保护 registrations：handleConn 写入，SDKRegistrations 并发读。
	sdkMu         sync.Mutex
	registrations map[string]sdk.Registration
}

// NewServer 构造一个尚未启动的 Server。
// path 为套接字路径，log 为日志器，reporter 用于将接收到的原始字节上报到后端。
func NewServer(path string, log logx.Logger, reporter Reporter) *Server {
	return &Server{
		Path:          path,
		conns:         make(map[net.Conn]struct{}),
		log:           log,
		reporter:      reporter,
		registrations: make(map[string]sdk.Registration),
	}
}

// Start 在 s.Path 上启动 Unix 域套接字监听。
// 启动前会删除可能存在的陕尸套接字文件，
// 随后在后台 goroutine 中进入 acceptLoop，调用后立即返回。
// 返回错误表示套接字创建或监听失败。
func (s *Server) Start() error {
	if err := removeStaleSocket(s.Path); err != nil {
		return err
	}

	listener, err := net.Listen("unix", s.Path)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.Path, err)
	}
	s.listener = listener

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel

	s.wg.Add(1)
	go s.acceptLoop(ctx)

	s.log.Info("Unix socket server started", "path", s.Path)
	return nil
}

func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to inspect stale socket %s: %w", path, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path %s", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("failed to remove stale socket %s: %w", path, err)
	}
	return nil
}

// Stop 优雅关闭服务器：
// 取消 acceptLoop 上下文、关闭监听、等待所有连接处理 goroutine 退出，并删除套接字文件。
func (s *Server) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.listener != nil {
		s.listener.Close()
	}
	// 关闭所有已接受的连接，让阻塞在 ReadFull 的 handleConn 退出。
	s.mu.Lock()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	os.Remove(s.Path)
	s.log.Info("Unix socket server stopped")
}

// acceptLoop 是后台接受连接的主循环。
// 每到达一条连接就会启动一个 goroutine 去 handleConn；
// ctx 被取消后，listener.Accept 返回错误且 ctx.Done 可读时退出。
func (s *Server) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				s.log.Error("Failed to accept connection", logx.ErrKey, err)
				continue
			}
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.handleConn(ctx, conn)
	}
}

// handleConn 负责从单个连接上按协议格式读取报文并上报。
// 会连续处理同一连接上发送的多个报文，遇到 EOF、读取错误、
// 报文长度非法（0 或 > MaxMessageLen）或 ctx 取消时返回。
// 名字字段为 sdk.HandshakeMarker 的帧是 SDK 版本握手（issue #6）：
// 应答后不转发给 Reporter；被结构化拒绝的连接就地关闭。
func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	// firstFrame 标记本连接是否还没见过数据帧：旧 SDK（不发握手帧）的
	// 连接按缺省 legacy 版本登记（absent-field default，双向兼容）。
	firstFrame := true
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// 读超时（#122）：首帧前用较紧的握手超时，之后每帧重置空闲阈值——
		// 挂住的插件连接不再永久占住 goroutine + fd。超时错误按 info 记一条
		// 后断开（常态是插件卡死/网络半开，不是服务端错误）。
		deadlineCfg := readDeadlines.Load().(readDeadlineConfig)
		deadline := time.Now().Add(deadlineCfg.idle)
		if firstFrame {
			deadline = time.Now().Add(deadlineCfg.handshake)
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			s.log.Error("Failed to set read deadline", logx.ErrKey, err)
			return
		}

		// 先读插件名
		pluginName := make([]byte, PluginNameLen)
		if _, err := io.ReadFull(conn, pluginName); err != nil {
			if err != io.EOF {
				readFailed(s, conn, "plugin name", err)
			}
			return
		}

		// 然后读数据长度
		dataLen := make([]byte, DataLenSize)
		if _, err := io.ReadFull(conn, dataLen); err != nil {
			if err != io.EOF {
				readFailed(s, conn, "data length", err)
			}
			return
		}

		// 数据长度不能为0，也不能超过200KB
		msgLen := binary.BigEndian.Uint32(dataLen)
		if msgLen == 0 || msgLen > MaxMessageLen {
			s.log.Error("Invalid message length", "length", msgLen)
			return
		}

		// 收到的数据是二进制串，直接上报
		body := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			readFailed(s, conn, "message body", err)
			return
		}

		name := strings.Trim(string(pluginName), "\x00")

		// SDK 版本握手帧（issue #6）：处理并应答，不进入数据上报链路。
		// 握手帧同样消耗 firstFrame：握手过的连接不再按 legacy 登记。
		if name == sdk.HandshakeMarker {
			firstFrame = false
			if !s.handleHandshake(conn, body) {
				return
			}
			continue
		}
		if firstFrame {
			// 旧 SDK：连接上没有握手帧。按 legacy（SDKVersion=0）登记，
			// 保持「新 agent + 旧插件」兼容，并在清单里如实标注。
			firstFrame = false
			s.recordRegistration(sdk.Registration{Plugin: name, At: time.Now()})
		}

		// 每条插件消息一行此前是 info（#122），高频插件下日志无界；降到 Debug。
		s.log.Debug("Received message",
			"plugin", name,
			"data_len", msgLen)
		// 上报数据
		err := s.reporter.Report(body, DefaultPluginTaskID)
		if err != nil {
			s.log.Error("Failed to report data",
				logx.ErrKey, err,
				"plugin", name)
		}
	}
}

// handleHandshake 处理 SDK 版本握手帧（issue #6）：解析客户端声明
// （sdk_version + capabilities），校验协议版本是否落在 agent 支持范围内，
// 回 ack 应答；不兼容时回结构化拒绝并关闭连接——明确拒绝，而不是
// 尽力而为。握手帧本身不会转发给 Reporter。
//
// 返回 false 表示连接应被关闭（拒绝或应答写失败）。
func (s *Server) handleHandshake(conn net.Conn, body []byte) bool {
	resp := sdk.HandshakeResponse{
		MinSupported: sdk.MinSupportedSDKVersion,
		MaxSupported: sdk.MaxSupportedSDKVersion,
	}
	var req sdk.HandshakeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		resp.Reason = fmt.Sprintf("malformed handshake payload: %v", err)
		s.log.Warn("plugin sdk handshake rejected", "reason", resp.Reason)
		s.writeHandshakeAck(conn, resp)
		return false
	}
	resp.NegotiatedVersion = sdk.SDKVersion
	if !sdk.IsSDKVersionSupported(req.SDKVersion) {
		resp.Reason = fmt.Sprintf(
			"sdk_version %d is not in supported range [%d,%d]",
			req.SDKVersion, sdk.MinSupportedSDKVersion, sdk.MaxSupportedSDKVersion)
		s.log.Warn("plugin sdk handshake rejected",
			"plugin", req.Plugin, "sdk_version", req.SDKVersion, "reason", resp.Reason)
		s.writeHandshakeAck(conn, resp)
		return false
	}
	resp.OK = true
	// 登记先于 ack：ack 是「协商已接受」的契约点，客户端读到 ack 即可能
	// 依赖登记结果（清单上报/能力协商）。先登记后应答，观测顺序才成立
	// （否则 CI 慢调度下，客户端读到 ack 时登记可能尚未落账——
	// TestServer_SDKRegistrationsSorted 曾因此偶发 registrations=1）。
	s.recordRegistration(sdk.Registration{
		Plugin:            req.Plugin,
		SDKVersion:        req.SDKVersion,
		PluginVersion:     req.PluginVersion,
		NegotiatedVersion: resp.NegotiatedVersion,
		Capabilities:      req.Capabilities,
		At:                time.Now(),
	})
	if !s.writeHandshakeAck(conn, resp) {
		return false
	}
	// ack 写失败仅说明插件没等到应答（可能放弃重连）；登记按插件名覆盖，
	// 重连握手会刷新同名字段，幽灵登记不成立。
	s.log.Info("plugin sdk handshake accepted",
		"plugin", req.Plugin,
		"sdk_version", req.SDKVersion,
		"negotiated_version", resp.NegotiatedVersion)
	return true
}

// writeHandshakeAck 以与数据帧相同的帧格式回握手应答；写失败只记录日志
// （插件可能已经放弃等待），返回 false 让调用方关闭连接。
func (s *Server) writeHandshakeAck(conn net.Conn, resp sdk.HandshakeResponse) bool {
	payload, err := json.Marshal(resp)
	if err != nil {
		s.log.Error("marshal sdk handshake ack failed", logx.ErrKey, err)
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(handshakeWriteTimeout))
	_, err = conn.Write(buildHandshakeFrame(payload))
	_ = conn.SetWriteDeadline(time.Time{})
	if err != nil {
		s.log.Warn("write sdk handshake ack failed", logx.ErrKey, err)
		return false
	}
	return true
}

// buildHandshakeFrame 以协议帧格式（保留名 + 大端长度 + 载荷）编码握手应答。
func buildHandshakeFrame(payload []byte) []byte {
	buf := make([]byte, PluginNameLen+DataLenSize+len(payload))
	copy(buf[:PluginNameLen], sdk.HandshakeMarker)
	binary.BigEndian.PutUint32(buf[PluginNameLen:PluginNameLen+DataLenSize], uint32(len(payload)))
	copy(buf[PluginNameLen+DataLenSize:], payload)
	return buf
}

// recordRegistration 记录一个插件的最近一次握手登记（按插件名覆盖）。
func (s *Server) recordRegistration(reg sdk.Registration) {
	s.sdkMu.Lock()
	defer s.sdkMu.Unlock()
	if s.registrations == nil {
		s.registrations = make(map[string]sdk.Registration)
	}
	s.registrations[reg.Plugin] = reg
}

// SDKRegistrations 返回本机插件 SDK 握手登记的快照（按插件名排序），
// 供插件清单/状态上报合并「实连协商」结果。
// SDKVersion==0 表示旧版 SDK（连接上无握手帧，缺省兼容路径）。
func (s *Server) SDKRegistrations() []sdk.Registration {
	s.sdkMu.Lock()
	defer s.sdkMu.Unlock()
	out := make([]sdk.Registration, 0, len(s.registrations))
	for _, reg := range s.registrations {
		out = append(out, reg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Plugin < out[j].Plugin })
	return out
}

// readFailed 统一处理读失败：读超时（空闲断开，#122）按 info 记录，
// 其余按 error——插件卡死/半开连接是常态，不该按服务端错误刷 ERROR。
func readFailed(s *Server, conn net.Conn, what string, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.log.Info("Plugin connection idle timeout, closing",
			"remote", conn.RemoteAddr().String(), "stage", what)
		return
	}
	s.log.Error("Failed to read "+what, "remote", conn.RemoteAddr().String(), logx.ErrKey, err)
}
