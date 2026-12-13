package selfupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// KeyIDFor 返回公钥的 key_id：公钥 SPKI(DER) 编码的 SHA-256 十六进制前 16 位。
// 与 agent 既有 config_version 的「规范化 JSON sha256 前 16 位」风格一致。
func KeyIDFor(pub ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])[:16]
}

// Keyring 是受信任的签名公钥集合。
type Keyring struct {
	keys    map[string]ed25519.PublicKey
	revoked map[string]bool
}

// NewKeyring 返回空 keyring。
func NewKeyring() *Keyring {
	return &Keyring{keys: map[string]ed25519.PublicKey{}, revoked: map[string]bool{}}
}

// Add 收录一个公钥，返回它的 key_id（已存在则原样返回）。
func (k *Keyring) Add(pub ed25519.PublicKey) string {
	id := KeyIDFor(pub)
	if k.keys == nil {
		k.keys = map[string]ed25519.PublicKey{}
	}
	if _, ok := k.keys[id]; !ok {
		k.keys[id] = pub
	}
	return id
}

// Lookup 按 key_id 取公钥；已吊销的 key 视为不存在。
func (k *Keyring) Lookup(keyID string) (ed25519.PublicKey, bool) {
	if k == nil || k.revoked[keyID] {
		return nil, false
	}
	pub, ok := k.keys[keyID]
	return pub, ok
}

// Revoke 吊销一个 key_id。
func (k *Keyring) Revoke(keyID string) {
	if k.revoked == nil {
		k.revoked = map[string]bool{}
	}
	k.revoked[keyID] = true
}

// Revoked 判断 key_id 是否已吊销。
func (k *Keyring) Revoked(keyID string) bool {
	return k != nil && k.revoked[keyID]
}

// LoadKeyringPEM 从 PEM 文本加载公钥集合。
func LoadKeyringPEM(pemBytes []byte) (*Keyring, error) {
	kr := NewKeyring()
	rest := pemBytes
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			continue
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("keyring: only ed25519 public keys are supported")
		}
		kr.Add(pub)
		count++
	}
	if count == 0 {
		return nil, errors.New("keyring: no ed25519 public key found")
	}
	return kr, nil
}

// KeyStatement 是「新公钥引入声明」：由一个已信任的 key 签名，
// 签名原文是 key_id 与 public_key_pem 的确定性 JSON。
type KeyStatement struct {
	KeyID        string `json:"key_id"`
	PublicKeyPEM string `json:"public_key_pem"`
	SignedBy     string `json:"signed_by"`
	Signature    string `json:"signature"`
}

// statementBytes 是引入声明的签名原文。
func statementBytes(st KeyStatement) ([]byte, error) {
	type wire struct {
		KeyID        string `json:"key_id"`
		PublicKeyPEM string `json:"public_key_pem"`
	}
	return json.Marshal(wire{KeyID: st.KeyID, PublicKeyPEM: st.PublicKeyPEM})
}

// SignStatement 用指定私钥为引入声明签名（发布方与测试用）。
func SignStatement(st KeyStatement, priv ed25519.PrivateKey) (KeyStatement, error) {
	payload, err := statementBytes(st)
	if err != nil {
		return st, err
	}
	st.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return st, nil
}

// AcceptStatement 用已信任（且未吊销）的 key 校验引入声明，
// 通过后把新公钥收录进 keyring。这是公钥轮换的信任传递路径。
func (k *Keyring) AcceptStatement(st KeyStatement) error {
	signer, ok := k.Lookup(st.SignedBy)
	if !ok {
		return fmt.Errorf("keyring: signing key %q is not trusted", st.SignedBy)
	}
	sig, err := base64.StdEncoding.DecodeString(st.Signature)
	if err != nil {
		return fmt.Errorf("keyring: signature is not base64: %w", err)
	}
	payload, err := statementBytes(st)
	if err != nil {
		return err
	}
	if !ed25519.Verify(signer, payload, sig) {
		return errors.New("keyring: key statement signature is invalid")
	}
	block, _ := pem.Decode([]byte(st.PublicKeyPEM))
	if block == nil {
		return errors.New("keyring: statement carries invalid public key pem")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("keyring: statement carries invalid public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return errors.New("keyring: only ed25519 public keys are supported")
	}
	if id := KeyIDFor(pub); id != st.KeyID {
		return fmt.Errorf("keyring: key_id mismatch: statement says %q, key is %q", st.KeyID, id)
	}
	k.Add(pub)
	return nil
}

// LoadRevoked 读取吊销列表：每行一个 key_id，空行与 # 注释忽略。
func LoadRevoked(path string) (map[string]bool, error) {
	out := map[string]bool{}
	if path == "" {
		return out, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[line] = true
	}
	return out, nil
}

// KeyringStore 按文件 mtime+size 热加载 keyring 与吊销列表。
type KeyringStore struct {
	Path        string
	RevokedPath string

	mu     sync.Mutex
	cached *Keyring
	mtime  time.Time
	size   int64
}

// Get 返回当前 keyring；文件有变化时重新加载（换 key 无需重启 agent）。
func (s *KeyringStore) Get() (*Keyring, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := os.Stat(s.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("keyring file %q not found", s.Path)
		}
		return nil, err
	}
	if s.cached != nil && st.ModTime().Equal(s.mtime) && st.Size() == s.size {
		return s.cached, nil
	}
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	kr, err := LoadKeyringPEM(raw)
	if err != nil {
		return nil, err
	}
	revoked, err := LoadRevoked(s.RevokedPath)
	if err != nil {
		return nil, err
	}
	for id := range revoked {
		kr.Revoke(id)
	}
	s.cached = kr
	s.mtime = st.ModTime()
	s.size = st.Size()
	return kr, nil
}
