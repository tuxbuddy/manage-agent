package httpreport

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oekit/logx"
	"gopkg.in/yaml.v3"
)

const relayCRLRefreshInterval = 30 * time.Second

// installRelayCertificateFiles 把控制面签发的证书包写到 <data_dir>/relay/tls/；
// 目录 0700、文件 0600（私钥/证书/CA/CRL 全部仅属主可读）。返回目录绝对/实际路径。
func installRelayCertificateFiles(dataDir string, bundle *RelayCertificateBundle) (string, error) {
	tlsDir := filepath.Join(dataDir, "relay", "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(tlsDir, 0o700); err != nil {
		return "", err
	}
	files := map[string]string{
		"ca.crt":    bundle.CAPEM,
		"relay.crt": bundle.CertPEM,
		"relay.key": bundle.KeyPEM,
	}
	if strings.TrimSpace(bundle.CRLPEM) != "" {
		files["crl.pem"] = bundle.CRLPEM
	}
	for name, content := range files {
		if err := writeFileAtomic0600(filepath.Join(tlsDir, name), []byte(content)); err != nil {
			return "", fmt.Errorf("write %s: %w", name, err)
		}
	}
	return tlsDir, nil
}

// injectRelayTLSPaths 把证书落盘路径写入下发清单的 relay.tls 段（agent 自身
// data_dir 决定的绝对路径），再交给 mergePluginConfigYAML 合并写回。
func injectRelayTLSPaths(incoming []byte, tlsDir string, hasCRL bool) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(incoming, &doc); err != nil {
		return nil, fmt.Errorf("parse incoming relay config: %w", err)
	}
	if doc == nil {
		return nil, fmt.Errorf("incoming relay config must be a YAML mapping")
	}
	relayMap, ok := doc["relay"].(map[string]any)
	if !ok {
		if doc["relay"] != nil {
			return nil, fmt.Errorf("incoming relay config field relay must be a mapping")
		}
		relayMap = map[string]any{}
		doc["relay"] = relayMap
	}
	tlsMap, ok := relayMap["tls"].(map[string]any)
	if !ok {
		if relayMap["tls"] != nil {
			return nil, fmt.Errorf("incoming relay.tls must be a mapping")
		}
		tlsMap = map[string]any{}
		relayMap["tls"] = tlsMap
	}
	tlsMap["ca_file"] = filepath.Join(tlsDir, "ca.crt")
	tlsMap["cert_file"] = filepath.Join(tlsDir, "relay.crt")
	tlsMap["key_file"] = filepath.Join(tlsDir, "relay.key")
	if hasCRL {
		tlsMap["crl_file"] = filepath.Join(tlsDir, "crl.pem")
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode relay config with TLS paths: %w", err)
	}
	return out, nil
}

// writeFileAtomic0600 原子写入 0600 文件（先写同目录临时文件再 rename）。
func writeFileAtomic0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".relay-tls-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// refreshRelayCRL 若本机已启用控制面中继证书（存在 crl.pem），从
// /api/v1/agent-ca/crl 拉取最新 CRL 并原子更新；未启用时零请求。
// 条件请求 304（#122）视为未变化：不写盘、不打扰 relay 重载。
func refreshRelayCRL(ctx context.Context, client *Client, dataDir string) error {
	path := filepath.Join(dataDir, "relay", "tls", "crl.pem")
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	fresh, notModified, err := client.FetchCRLIfModified(ctx)
	if err != nil {
		return err
	}
	if notModified {
		return nil
	}
	current, _ := os.ReadFile(path)
	if bytes.Equal(current, fresh) {
		return nil
	}
	return writeFileAtomic0600(path, fresh)
}

// runRelayCRLRefreshLoop 周期刷新中继 CRL 文件；relay 插件按 mtime 惰性重载，
// 吊销后的新握手在下一次刷新后即拒绝。周期带 ±15% 抖动（#122：固定 30s
// 全量下载改为条件请求 + 相位错开，控制面不可达时不会同相重试）。
func runRelayCRLRefreshLoop(ctx context.Context, client *Client, dataDir string, log logx.Logger) {
	lastErr := ""
	lastWarnAt := time.Time{}
	for {
		if err := refreshRelayCRL(ctx, client, dataDir); err != nil {
			// 同一个错误（例如控制面 agent CA 未配置）不按 30s 刷屏：
			// 仅在错误内容变化或距上次告警超过 10 分钟时再 Warn。
			msg := err.Error()
			if msg != lastErr || time.Since(lastWarnAt) >= 10*time.Minute {
				log.Warn("refresh relay CRL failed", logx.ErrKey, err)
				lastErr = msg
				lastWarnAt = time.Now()
			}
		} else {
			lastErr = ""
		}
		if !sleepAfter(ctx, jitterInterval(relayCRLRefreshInterval)) {
			return
		}
	}
}
