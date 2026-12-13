package upgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// 升级包签名契约（issue #4）。
//
// 控制面（manage-service 仓库侧 internal/app/repository/signature.go）用
// ed25519 私钥对升级动作的确定性序列化（CanonicalUpgradePayload）签名，
// agent 侧用随节点身份分发的公钥集合（Keyring）强制校验：
//   - key_id 未知或已吊销 → 拒绝；
//   - 签名与载荷不匹配 → 拒绝；
//   - 需要校验而动作未携带签名 → 拒绝（fail closed）。
//
// 公钥轮换与吊销复用 selfupdate 的 KeyringStore：替换 keys_file 即换钥，
// 无需重启 agent；吊销列表逐行一个 key_id，命中即失效。

// CanonicalUpgradePayload 是升级签名的原文：任务通道（UpgradeAction）与
// HTTP 运维通道（httpreport upgradePayload）共用同一序列化，保证两条
// 通道的签名互认、发布方只需签一次。
//
// 字段顺序即签名原文的 JSON 字段顺序，同一逻辑载荷永远产出同一串字节。
// ArtifactID 统一为字符串形态（任务通道本身是 string，HTTP 通道是
// uint64，调用方用十进制字符串填入）。
type CanonicalUpgradePayload struct {
	ArtifactID    string `json:"artifact_id"`
	TargetVersion string `json:"target_version"`
	MD5           string `json:"md5,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Size          int64  `json:"size,omitempty"`
}

// CanonicalBytes 返回签名原文（确定性 JSON）。摘要统一小写：签发方与
// 校验方对大小写的书写差异不影响签名原文。
func (p CanonicalUpgradePayload) CanonicalBytes() ([]byte, error) {
	return json.Marshal(canonicalUpgradePayloadWire{
		ArtifactID:    p.ArtifactID,
		TargetVersion: p.TargetVersion,
		MD5:           strings.ToLower(strings.TrimSpace(p.MD5)),
		SHA256:        strings.ToLower(strings.TrimSpace(p.SHA256)),
		Size:          p.Size,
	})
}

// canonicalUpgradePayloadWire 固定字段顺序，保证同一逻辑载荷产出同一串字节。
type canonicalUpgradePayloadWire struct {
	ArtifactID    string `json:"artifact_id"`
	TargetVersion string `json:"target_version"`
	MD5           string `json:"md5,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Size          int64  `json:"size,omitempty"`
}

// VerifyUpgradeSignature 校验升级动作签名。keyring 中的 key 必须存在且
// 未被吊销；签名是 base64 编码的 ed25519 分离签名。
func VerifyUpgradeSignature(payload CanonicalUpgradePayload, signature, keyID string, kr *selfupdate.Keyring) error {
	if kr == nil {
		return errors.New("signature verification requires a trusted keyring")
	}
	if strings.TrimSpace(signature) == "" {
		return errors.New("signature is required")
	}
	if strings.TrimSpace(keyID) == "" {
		return errors.New("key_id is required")
	}
	pub, ok := kr.Lookup(strings.TrimSpace(keyID))
	if !ok {
		return fmt.Errorf("upgrade signing key %q is not trusted (unknown or revoked)", keyID)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signature))
	if err != nil {
		return fmt.Errorf("upgrade signature is not base64: %w", err)
	}
	payloadBytes, err := payload.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payloadBytes, sig) {
		return errors.New("upgrade signature is invalid")
	}
	return nil
}

// SignatureRequired 报告该动作是否必须携带签名：密钥集合可用（配置显式
// 指定或默认路径存在）即强制 —— 校验可绕过的升级通道没有存在价值
// （与 selfupdate 同一纪律）。
func (u *Upgrader) signatureRequired() bool {
	return u.cfg.RequireSignature || u.keyring != nil
}

// loadKeyring 构造任务通道的公钥集合提供方。KeysFile 显式配置时直接使用；
// 未配置时探测二进制同目录的 upgrade-keys.pem（零配置运维路径：把公钥
// 放到 agent 安装目录即可启用强制签名校验）。两处都缺失时返回 nil，
// 通道退回 MD5+SHA256 完整性校验（保留审计）。
func loadKeyring(keysFile, revokedFile, execDir string) (*selfupdate.KeyringStore, error) {
	path := strings.TrimSpace(keysFile)
	if path == "" {
		candidate := filepath.Join(execDir, DefaultKeysFilename)
		if _, err := os.Stat(candidate); err != nil {
			return nil, nil
		}
		path = candidate
	}
	return &selfupdate.KeyringStore{Path: path, RevokedPath: strings.TrimSpace(revokedFile)}, nil
}

// DefaultKeysFilename 是任务通道默认探测的公钥文件名（位于 agent 二进制同目录）。
const DefaultKeysFilename = "upgrade-keys.pem"

// SignedAction 报告动作是否携带签名材料。
func (a UpgradeAction) SignedAction() bool {
	return strings.TrimSpace(a.Signature) != "" || strings.TrimSpace(a.KeyID) != ""
}

// canonicalPayload 把任务通道动作映射为签名原文。
func (a UpgradeAction) canonicalPayload() CanonicalUpgradePayload {
	return CanonicalUpgradePayload{
		ArtifactID:    a.ArtifactID,
		TargetVersion: a.TargetVersion,
		MD5:           strings.ToLower(strings.TrimSpace(a.MD5)),
		SHA256:        strings.ToLower(strings.TrimSpace(a.SHA256)),
		Size:          a.Size,
	}
}

// verifyActionSignature 用当前 keyring 校验动作签名；keyring 不可用时
// 返回错误（调用方保证仅在需要校验时进入本函数）。
func (u *Upgrader) verifyActionSignature(action UpgradeAction) error {
	kr, err := u.keyring.Get()
	if err != nil {
		return fmt.Errorf("load upgrade keys: %w", err)
	}
	return VerifyUpgradeSignature(action.canonicalPayload(), action.Signature, action.KeyID, kr)
}
