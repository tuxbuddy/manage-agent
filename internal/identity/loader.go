// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package identity 负责从已落盘的客户端证书中恢复本机 agent_id。
//
// 背景：agent 在首次注册时把 asset-manager 颁发的 client.crt / client.key
// 写到 dataDir 下。该证书的 Subject.CommonName 即十进制的 agent_id（参见
// asset-manager/internal/ca/ca.go）。当 agent 进程重启、跳过注册分支时，
// 必须从这份证书把 agent_id 还原出来，否则 heartbeat / reporter / collector
// 会全程使用 agent_id=0，进而导致控制面与 small-data ack 全链路失效（P0-A）。
package identity

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ErrNotPresent 表示 dataDir 下尚未落盘 client.crt（agent 还没注册过，
// 或证书被人为清理）。调用方应据此选择走注册分支而非直接失败。
var ErrNotPresent = errors.New("identity: client.crt not present")

// clientCertFile 是 dataDir 下客户端证书的固定文件名。与
// agent/internal/register/register.go::WriteFile 写入的文件名保持一致。
const clientCertFile = "client.crt"

// LoadAgentID 读取 dataDir/client.crt，解析 X.509 证书的 Subject.CommonName，
// 把它当成十进制 uint64 返回。
//
// 错误约定：
//   - 文件不存在        → (0, ErrNotPresent)
//   - 文件存在但解析失败 → (0, err)，err 为 wrap 后的具体原因
//   - CommonName 解析得到的 id 为 0 → (0, error)，避免把"恢复失败"伪装成"成功获取 0"
func LoadAgentID(dataDir string) (uint64, error) {
	path := filepath.Join(dataDir, clientCertFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrNotPresent
		}
		return 0, fmt.Errorf("identity: read %s: %w", path, err)
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return 0, fmt.Errorf("identity: %s is not PEM-encoded", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, fmt.Errorf("identity: parse %s: %w", path, err)
	}

	cn := cert.Subject.CommonName
	id, err := strconv.ParseUint(cn, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("identity: parse CN %q: %w", cn, err)
	}
	if id == 0 {
		return 0, errors.New("identity: client cert CN is 0")
	}
	return id, nil
}
