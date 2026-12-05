// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package register

import (
	"fmt"
	"os"
	"path/filepath"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	assetpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/asset"
	commonpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/common"
	"github.com/yi-nology/manage-agent/internal/connector"
)

// FrameConn 是 Register 需要从连接上收发帧的最小接口。
// 在生产中由 *connector.Connector 满足；在测试中可替换为一个
// 基于 net.Pipe 或内存 channel 的 fake。
type FrameConn interface {
	SendFrame(frame *protocol.Frame) error
	ReadFrame() (*protocol.Frame, error)
}

// 编译期断言：Connector 必须满足 FrameConn。
var _ FrameConn = (*connector.Connector)(nil)

// Register 处理 agent 的注册流程。
type Register struct {
	conn    FrameConn
	dataDir string
	uuid    string
	ip      string
	mac     string
	log     *zap.Logger
}

// New 创建一个新的 Register 处理器。
func New(conn FrameConn, dataDir, uuid, ip, mac string, log *zap.Logger) *Register {
	return &Register{conn: conn, dataDir: dataDir, uuid: uuid, ip: ip, mac: mac, log: log}
}

// Execute 执行注册流程。
// 成功时返回服务端分配的 agent_id。
func (r *Register) Execute() (uint64, error) {
	// 构建注册请求。
	req := &assetpb.RegisterRequest{
		Info: &commonpb.AgentInfo{
			Uuid: r.uuid,
			Ip:   r.ip,
			Mac:  r.mac,
		},
	}

	payload, err := proto.Marshal(req)
	if err != nil {
		return 0, fmt.Errorf("marshal register request: %w", err)
	}

	// 发送 REGISTER 帧。
	frame := &protocol.Frame{
		Type:    protocol.TypeRegister,
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: payload,
	}
	if err := r.conn.SendFrame(frame); err != nil {
		return 0, fmt.Errorf("send register frame: %w", err)
	}

	// 读取响应。
	respFrame, err := r.conn.ReadFrame()
	if err != nil {
		return 0, fmt.Errorf("read register response: %w", err)
	}

	// gateway 基础设施失败会以 TypeError（0xFF）回写，payload 是一段
	// UTF-8 错误分类字符串（例如 "backend unavailable" / "decode error"）。
	// 立刻返回一个描述性的 error，避免 agent 误把 payload 当成 RegisterResponse。
	if respFrame.Type == protocol.TypeError {
		return 0, fmt.Errorf("gateway returned error frame during register: %s",
			string(respFrame.Payload))
	}

	// 类型必须严格匹配 TypeRegisterResp（0x0B）。其他类型意味着协议错配：
	// 可能是 gateway 版本不匹配，或者帧被错误路由到了此 ReadFrame 上。
	if respFrame.Type != protocol.TypeRegisterResp {
		return 0, fmt.Errorf("unexpected response frame type: got %s, want REGISTER_RESP",
			respFrame.Type)
	}

	var resp assetpb.RegisterResponse
	if err := proto.Unmarshal(respFrame.Payload, &resp); err != nil {
		return 0, fmt.Errorf("unmarshal register response: %w", err)
	}

	if !resp.Success {
		return 0, fmt.Errorf("registration rejected: %s", resp.ErrorMessage)
	}

	// 持久化证书和密钥。
	if err := r.persistCert(resp.CertPem, resp.KeyPem, resp.CaCertPem); err != nil {
		return 0, fmt.Errorf("persist cert: %w", err)
	}

	r.log.Info("registration successful", zap.Uint64("agent_id", resp.AgentId))
	return resp.AgentId, nil
}

func (r *Register) persistCert(certPEM, keyPEM, caCertPEM []byte) error {
	if err := os.MkdirAll(r.dataDir, 0700); err != nil {
		return fmt.Errorf("failed to create cert data dir %q: %w", r.dataDir, err)
	}

	if err := os.WriteFile(filepath.Join(r.dataDir, "client.crt"), certPEM, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(r.dataDir, "client.key"), keyPEM, 0600); err != nil {
		return err
	}
	if len(caCertPEM) > 0 {
		if err := os.WriteFile(filepath.Join(r.dataDir, "ca.crt"), caCertPEM, 0644); err != nil {
			return err
		}
	}
	return nil
}
