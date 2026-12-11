package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	// ErrInvalidMagic 表示帧头魔数与期望值不一致（通常是对端不是本协议）。
	ErrInvalidMagic = errors.New("invalid magic number")
	// ErrFrameTooLarge 表示帧长度或 payload 超过该帧类型允许的上限。
	ErrFrameTooLarge = errors.New("frame too large")
	// ErrFrameTooSmall 表示帧长度小于帧头长度。
	ErrFrameTooSmall = errors.New("frame too small")
	// ErrUnknownType 表示帧类型不在协议已知集合内。
	ErrUnknownType = errors.New("unknown frame type")
	// ErrUnsupportedVersion 表示协议版本不受支持。
	ErrUnsupportedVersion = errors.New("unsupported protocol version")
)

// Frame 表示一个完整的协议帧。
type Frame struct {
	Type    FrameType
	Version uint8
	SeqID   uint32
	Payload []byte
}

// Encode 把帧按线上格式写入 w。
func Encode(w io.Writer, f *Frame) error {
	buf, err := EncodeBytes(f)
	if err != nil {
		return err
	}
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	return nil
}

// EncodeBytes 把帧编码为字节切片。
func EncodeBytes(f *Frame) ([]byte, error) {
	if f == nil {
		return nil, errors.New("encode: nil frame")
	}
	total := HeaderSize + len(f.Payload)
	if uint32(total) > MaxFrameSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, total, MaxFrameSize)
	}
	if err := checkPayloadSize(f.Type, uint32(len(f.Payload))); err != nil {
		return nil, err
	}

	buf := make([]byte, total)
	binary.BigEndian.PutUint16(buf[0:2], Magic)
	binary.BigEndian.PutUint32(buf[2:6], uint32(total))
	buf[6] = byte(f.Type)
	buf[7] = f.Version
	binary.BigEndian.PutUint32(buf[8:12], f.SeqID)
	copy(buf[HeaderSize:], f.Payload)
	return buf, nil
}

// Decode 从 r 读取一个完整帧。
func Decode(r io.Reader) (*Frame, error) {
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	f, payloadLen, err := parseHeader(header)
	if err != nil {
		return nil, err
	}
	if payloadLen > 0 {
		f.Payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return nil, fmt.Errorf("read payload: %w", err)
		}
	}
	return f, nil
}

// DecodeBytes 从字节切片解析一个帧。
func DecodeBytes(data []byte) (*Frame, error) {
	if len(data) < HeaderSize {
		return nil, fmt.Errorf("%w: %d < %d", ErrFrameTooSmall, len(data), HeaderSize)
	}
	f, payloadLen, err := parseHeader(data[:HeaderSize])
	if err != nil {
		return nil, err
	}
	if uint32(len(data)) < HeaderSize+payloadLen {
		return nil, fmt.Errorf("incomplete frame: have %d bytes, need %d", len(data), HeaderSize+payloadLen)
	}
	if payloadLen > 0 {
		f.Payload = make([]byte, payloadLen)
		copy(f.Payload, data[HeaderSize:HeaderSize+payloadLen])
	}
	return f, nil
}

// parseHeader 校验帧头并返回帧骨架与 payload 长度。
func parseHeader(header []byte) (*Frame, uint32, error) {
	if magic := binary.BigEndian.Uint16(header[0:2]); magic != Magic {
		return nil, 0, fmt.Errorf("%w: got 0x%04X, want 0x%04X", ErrInvalidMagic, magic, Magic)
	}
	total := binary.BigEndian.Uint32(header[2:6])
	if total < uint32(HeaderSize) {
		return nil, 0, fmt.Errorf("%w: %d < %d", ErrFrameTooSmall, total, HeaderSize)
	}
	if total > MaxFrameSize {
		return nil, 0, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, total, MaxFrameSize)
	}

	ft := FrameType(header[6])
	if !ft.IsValid() {
		return nil, 0, fmt.Errorf("%w: 0x%02X", ErrUnknownType, header[6])
	}
	payloadLen := total - uint32(HeaderSize)
	if err := checkPayloadSize(ft, payloadLen); err != nil {
		return nil, 0, err
	}

	version := header[7]
	if version != ProtocolVersion {
		return nil, 0, fmt.Errorf("%w: got 0x%02X, want 0x%02X", ErrUnsupportedVersion, version, ProtocolVersion)
	}

	return &Frame{
		Type:    ft,
		Version: version,
		SeqID:   binary.BigEndian.Uint32(header[8:12]),
	}, payloadLen, nil
}

// checkPayloadSize 校验 payload 长度未超过该帧类型上限。
func checkPayloadSize(t FrameType, n uint32) error {
	if max := t.MaxPayloadSize(); n > max {
		return fmt.Errorf("%w: %s payload %d > %d", ErrFrameTooLarge, t, n, max)
	}
	return nil
}
