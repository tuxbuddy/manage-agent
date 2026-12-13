// Command agent-releasesign 是自助升级（self-update）清单的发布侧签名工具。
//
// 刻意放在 manage-agent 仓内并复用 internal/selfupdate 的 SignRelease /
// CanonicalBytes / KeyIDFor：签名原文与 agent 验签用的是同一份代码，
// 契约漂移在编译期就会暴露，而不是在现网升级时。
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

type options struct {
	binary      string
	version     string
	os          string
	arch        string
	url         string
	key         string
	channel     string
	minAgentVer string
	notes       string
	out         string
	pubkeyOut   string
	now         time.Time
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "agent-releasesign:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agent-releasesign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.binary, "binary", "", "agent 二进制路径（必填）")
	fs.StringVar(&o.version, "version", "", "版本号，如 0.3.0（必填）")
	fs.StringVar(&o.os, "os", runtime.GOOS, "目标 OS")
	fs.StringVar(&o.arch, "arch", runtime.GOARCH, "目标架构")
	fs.StringVar(&o.url, "url", "", "制品直链（http/https，必填）")
	fs.StringVar(&o.key, "key", "", "ed25519 私钥 PEM（PKCS8，必填）")
	fs.StringVar(&o.channel, "channel", "stable", "通道 stable|beta")
	fs.StringVar(&o.minAgentVer, "min-agent-version", "", "最低可升级 agent 版本（可选）")
	fs.StringVar(&o.notes, "notes", "", "版本说明（可选）")
	fs.StringVar(&o.out, "out", "-", "清单输出路径（- = stdout）")
	fs.StringVar(&o.pubkeyOut, "pubkey-out", "", "同时导出公钥 PEM（agent 侧 keyring，可选）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if o.binary == "" || o.version == "" || o.url == "" || o.key == "" {
		return errors.New("-binary/-version/-url/-key are required")
	}
	manifest, pubPEM, err := signManifest(o)
	if err != nil {
		return err
	}
	if o.out == "-" {
		fmt.Fprintln(stdout, string(manifest))
	} else {
		if err := os.WriteFile(o.out, append(manifest, '\n'), 0o644); err != nil {
			return fmt.Errorf("write manifest: %w", err)
		}
	}
	if o.pubkeyOut != "" {
		if err := os.WriteFile(o.pubkeyOut, pubPEM, 0o644); err != nil {
			return fmt.Errorf("write pubkey: %w", err)
		}
	}
	return nil
}

// signManifest 构造并签名一份单条目清单，返回清单 JSON 与公钥 PEM。
func signManifest(o options) ([]byte, []byte, error) {
	raw, err := os.ReadFile(o.binary)
	if err != nil {
		return nil, nil, fmt.Errorf("read binary: %w", err)
	}
	keyPEM, err := os.ReadFile(o.key)
	if err != nil {
		return nil, nil, fmt.Errorf("read key: %w", err)
	}
	priv, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, nil, err
	}

	sum := sha256.Sum256(raw)
	rel := selfupdate.Release{
		Version:         o.version,
		OS:              o.os,
		Arch:            o.arch,
		URL:             o.url,
		SHA256:          hex.EncodeToString(sum[:]),
		Size:            int64(len(raw)),
		ReleasedAt:      o.now.UTC().Truncate(time.Second),
		MinAgentVersion: o.minAgentVer,
		Notes:           o.notes,
	}
	sig, err := selfupdate.SignRelease(rel, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("sign release: %w", err)
	}
	rel.Signature = sig
	rel.KeyID = selfupdate.KeyIDFor(priv.Public().(ed25519.PublicKey))

	manifest := struct {
		Schema      string               `json:"schema"`
		Channel     string               `json:"channel"`
		GeneratedAt time.Time            `json:"generated_at"`
		Releases    []selfupdate.Release `json:"releases"`
	}{
		Schema:      selfupdate.ManifestSchema,
		Channel:     o.channel,
		GeneratedAt: o.now.UTC().Truncate(time.Second),
		Releases:    []selfupdate.Release{rel},
	}
	out, err := json.MarshalIndent(&manifest, "", "  ")
	if err != nil {
		return nil, nil, err
	}

	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return out, pubPEM, nil
}

// parsePrivateKey 解析 PKCS8 ed25519 私钥 PEM。
func parsePrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block in key file")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key is not ed25519")
	}
	return priv, nil
}
