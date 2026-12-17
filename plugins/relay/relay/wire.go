// Package relay 是通用多跳中继的核心库（协议、会话、前缀路由、端点/入口）。
//
// 线协议（wire protocol）：
//   - 隧道建链后由 yamux 承载多条 stream；
//   - 每条 stream 首部是 4 字节大端长度 + JSON 帧：
//     入口/中继写 OpenRequest，下游回 OpenResponse（OK/ERR），OK 之后是裸字节流；
//   - 握手 stream 用 Hello/HelloAck 交换节点前缀并确定父子关系。
package relay

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ProtocolVersion 是线协议版本。
const ProtocolVersion = 1

// 长度前缀上限：OPEN/HELLO 头不允许无界（防内存放大）。
const maxFrameBytes = 64 << 10

// 错误码（OpenResponse.Error / RelayError.Code）。
const (
	ErrCodeNoRoute     = "no_route"
	ErrCodeDenied      = "denied"
	ErrCodeUnreachable = "unreachable"
	ErrCodeDeadline    = "deadline"
	ErrCodeLoop        = "loop"
	ErrCodeBusy        = "busy"
	ErrCodeBadRequest  = "bad_request"
	// ErrCodeE2EFailed 是端到端内层 TLS 握手/协商失败（manage-agent#103）；
	// fail-closed，不降级明文。
	ErrCodeE2EFailed = "e2e_failed"
)

// Hello 是建链握手帧（dialer → listener）。
// Priority / LinkAddr 是主备链路元数据（manage-agent#104，缺省 0/空兼容旧版本）。
type Hello struct {
	V        int    `json:"v"`
	NodeID   string `json:"node_id"`
	Role     string `json:"role,omitempty"`
	Version  string `json:"version,omitempty"`
	Priority int    `json:"priority,omitempty"`
	LinkAddr string `json:"link_addr,omitempty"`
	// Failback 是拨号侧 ha.failback 策略：对端据此决定主链路恢复后是否自动回切。
	Failback bool `json:"failback,omitempty"`
}

// HelloAck 是握手应答（listener → dialer）。
type HelloAck struct {
	V      int    `json:"v"`
	OK     bool   `json:"ok"`
	NodeID string `json:"node_id,omitempty"`
	Error  string `json:"error,omitempty"`
}

// OpenRequest 是一条代理流首部的 OPEN 头。
type OpenRequest struct {
	V        int               `json:"v"`
	Target   string            `json:"target"`
	Service  string            `json:"service"`
	TraceID  string            `json:"trace_id,omitempty"`
	Origin   string            `json:"origin,omitempty"`
	Hops     int               `json:"hops,omitempty"`
	Deadline int64             `json:"deadline_ms,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	// E2E 表示本条流协商 A↔D 内层 TLS 加密（入口 ingress.e2e=true）；
	// 与端点 expose.e2e 不一致时端点明确拒绝（denied），握手失败返回 e2e_failed。
	E2E bool `json:"e2e,omitempty"`
}

// OpenResponse 是一条代理流首部的应答头（OK=true 之后进入裸字节转发）。
type OpenResponse struct {
	V       int    `json:"v"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// RelayError 是带错误码的中继错误（Dial 返回 / 日志区分用）。
type RelayError struct {
	Code    string
	Message string
}

func (e *RelayError) Error() string {
	if e.Message == "" {
		return "relay: " + e.Code
	}
	return fmt.Sprintf("relay: %s: %s", e.Code, e.Message)
}

// CodeOf 提取错误码（非 RelayError 返回空串）。
func CodeOf(err error) string {
	var re *RelayError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

func writeFrame(w io.Writer, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(payload) > maxFrameBytes {
		return fmt.Errorf("relay frame too large: %d", len(payload))
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(payload)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func readFrame(r io.Reader, out any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > maxFrameBytes {
		return fmt.Errorf("relay frame size out of range: %d", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, out)
}

// IsPrefix 报告 parent 是否是 child 的前缀（层级节点 ID 的祖先关系，含相等）。
// 根 "/" 是所有节点的祖先。
func IsPrefix(parent, child string) bool {
	if parent == child {
		return true
	}
	if parent == "/" {
		return len(child) > 0 && child[0] == '/'
	}
	return len(child) > len(parent) && child[:len(parent)] == parent && child[len(parent)] == '/'
}

// strictAncestor 报告 parent 是否是 child 的严格祖先（不相等）。
func strictAncestor(parent, child string) bool {
	return parent != child && IsPrefix(parent, child)
}
