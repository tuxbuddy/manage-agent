package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"go.uber.org/zap"
	"io"
	"net"
	"os"
	"strings"
	"sync"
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
)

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
	log      *zap.Logger
	reporter Reporter
}

// NewServer 构造一个尚未启动的 Server。
// path 为套接字路径，log 为日志器，reporter 用于将接收到的原始字节上报到后端。
func NewServer(path string, log *zap.Logger, reporter Reporter) *Server {
	return &Server{
		Path:     path,
		conns:    make(map[net.Conn]struct{}),
		log:      log,
		reporter: reporter,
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

	s.log.Info("Unix socket server started", zap.String("path", s.Path))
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
				s.log.Error("Failed to accept connection", zap.Error(err))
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
func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// 先读插件名
		pluginName := make([]byte, PluginNameLen)
		if _, err := io.ReadFull(conn, pluginName); err != nil {
			if err != io.EOF {
				s.log.Error("Failed to read plugin name", zap.Error(err))
			}
			return
		}

		// 然后读数据长度
		dataLen := make([]byte, DataLenSize)
		if _, err := io.ReadFull(conn, dataLen); err != nil {
			if err != io.EOF {
				s.log.Error("Failed to read data length", zap.Error(err))
			}
			return
		}

		// 数据长度不能为0，也不能超过200KB
		msgLen := binary.BigEndian.Uint32(dataLen)
		if msgLen == 0 || msgLen > MaxMessageLen {
			s.log.Error("Invalid message length", zap.Uint32("length", msgLen))
			return
		}

		// 收到的数据是二进制串，直接上报
		body := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			s.log.Error("Failed to read message body", zap.Uint32("length", msgLen), zap.Error(err))
			return
		}

		// 打印插件名和数据长度
		s.log.Info("Received message",
			zap.String("plugin", strings.Trim(string(pluginName), "\x00")),
			zap.Uint32("data_len", msgLen))
		// 上报数据
		err := s.reporter.Report(body, DefaultPluginTaskID)
		if err != nil {
			s.log.Error("Failed to report data",
				zap.Error(err),
				zap.String("plugin", strings.Trim(string(pluginName), "\x00")))
		}
	}
}
