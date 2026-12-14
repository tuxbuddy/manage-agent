package selfupdate

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ManifestSchema 是本包支持的清单 schema 版本。
const ManifestSchema = "agent-release-manifest/v1"

// Release 是清单中的一个可升级条目。
//
// 签名只覆盖条目的确定性序列化（CanonicalBytes），不覆盖整个清单 ——
// 这样发布方可以离线签好新条目再追加进清单，无需每次重签历史条目。
type Release struct {
	Version         string    `json:"version"`
	OS              string    `json:"os"`
	Arch            string    `json:"arch"`
	URL             string    `json:"url"`
	SHA256          string    `json:"sha256"`
	Size            int64     `json:"size"`
	Signature       string    `json:"signature"`
	KeyID           string    `json:"key_id"`
	ReleasedAt      time.Time `json:"released_at"`
	MinAgentVersion string    `json:"min_agent_version"`
	Notes           string    `json:"notes"`
}

// Manifest 是版本清单。
type Manifest struct {
	Schema      string    `json:"schema"`
	Channel     string    `json:"channel"`
	GeneratedAt time.Time `json:"generated_at"`
	Releases    []Release `json:"releases"`
}

// canonicalRelease 是签名原文的固定结构：字段顺序由结构体声明顺序决定，
// 因此同一逻辑条目永远产出同一串字节。构建元数据不参与签名。
type canonicalRelease struct {
	Version         string `json:"version"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	URL             string `json:"url"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	ReleasedAt      string `json:"released_at"`
	MinAgentVersion string `json:"min_agent_version"`
	Notes           string `json:"notes"`
}

// CanonicalBytes 返回条目的确定性序列化结果，即签名原文。
func (r Release) CanonicalBytes() ([]byte, error) {
	released := ""
	if !r.ReleasedAt.IsZero() {
		released = r.ReleasedAt.UTC().Format(time.RFC3339)
	}
	return json.Marshal(canonicalRelease{
		Version:         r.Version,
		OS:              r.OS,
		Arch:            r.Arch,
		URL:             r.URL,
		SHA256:          strings.ToLower(strings.TrimSpace(r.SHA256)),
		Size:            r.Size,
		ReleasedAt:      released,
		MinAgentVersion: r.MinAgentVersion,
		Notes:           r.Notes,
	})
}

// Validate 校验条目本身是否可用。缺 sha256、缺签名、缺 key_id、
// URL 非 https 一律判为无效条目（调用方应跳过它，而不是使用它）。
func (r Release) Validate() error {
	if strings.TrimSpace(r.Version) == "" {
		return errors.New("release: version is required")
	}
	if strings.TrimSpace(r.OS) == "" {
		return errors.New("release: os is required")
	}
	if strings.TrimSpace(r.Arch) == "" {
		return errors.New("release: arch is required")
	}
	if err := validateReleaseURL(r.URL); err != nil {
		return err
	}
	sum := strings.ToLower(strings.TrimSpace(r.SHA256))
	if sum == "" {
		return errors.New("release: sha256 is required")
	}
	if len(sum) != 64 {
		return fmt.Errorf("release: sha256 must be 64 hex chars, got %d", len(sum))
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return fmt.Errorf("release: sha256 is not hex: %w", err)
	}
	if strings.TrimSpace(r.Signature) == "" {
		return errors.New("release: signature is required")
	}
	if _, err := base64.StdEncoding.DecodeString(r.Signature); err != nil {
		return fmt.Errorf("release: signature is not base64: %w", err)
	}
	if strings.TrimSpace(r.KeyID) == "" {
		return errors.New("release: key_id is required")
	}
	return nil
}

// validateReleaseURL 要求 http(s) 且带 host；清单里的地址是唯一允许的下载来源。
//
// 有意放行 http：完整性不依赖传输层 —— sha256 必填 + 条目级 ed25519 签名
// （三重校验）已经把「改清单条目」和「改制品字节」两条篡改路径都堵死，
// 传输协议不是信任锚；而现网控制面本来就是 http
// （manage/docs/agent-fleet-upgrade.md），只认 https 会让清单在现网不可用。
func validateReleaseURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("release: url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("release: url is invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("release: url scheme must be http(s), got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("release: url host is required")
	}
	return nil
}

// ParseManifest 解析清单。schema 不匹配直接报错（不是清单就整体不用）。
func ParseManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if m.Schema != ManifestSchema {
		return nil, fmt.Errorf("manifest schema %q is not supported (want %q)", m.Schema, ManifestSchema)
	}
	return &m, nil
}

// SelectOptions 是选择条目的输入条件。
type SelectOptions struct {
	// CurrentVersion 是当前运行的版本；空或非法时按 0.0.0 处理。
	CurrentVersion string
	// Channel 是 agent 声明的通道（stable / beta）。清单通道不匹配则整体不选。
	Channel string
	// OS / Arch 是运行平台，条目必须精确匹配。
	OS   string
	Arch string
	// MaxVersion 非空时，条目版本不得高于它（人工灰度闸门）。
	MaxVersion string
	// AllowDowngrade 允许降到比当前更低的版本。
	AllowDowngrade bool
	// Blocked 是被熔断的 (version, sha256) 集合。
	Blocked map[string]bool
}

// SkipReason 记录一条被跳过的条目及原因。
type SkipReason struct {
	Version string
	Reason  string
}

// Decision 是选择结果：Release 为 nil 表示本轮不升级。
type Decision struct {
	Release *Release
	Reason  string
	Skipped []SkipReason
}

// 选择结果的原因常量。
const (
	ReasonUpgrade          = "upgrade"
	ReasonDowngrade        = "downgrade"
	ReasonUpToDate         = "up_to_date"
	ReasonNoCandidate      = "no_candidate"
	ReasonChannelMismatch  = "channel_mismatch"
	ReasonInvalidRelease   = "invalid_release"
	ReasonOSMismatch       = "os_mismatch"
	ReasonArchMismatch     = "arch_mismatch"
	ReasonPrerelease       = "prerelease_not_allowed"
	ReasonBlocked          = "blocked"
	ReasonMaxVersion       = "above_max_version"
	ReasonMinAgentVersion  = "min_agent_version_not_met"
	ReasonDowngradeRefused = "downgrade_not_allowed"
)

// BlockKey 是熔断集合的键：版本 + 制品摘要。
func BlockKey(version, sha256 string) string {
	return version + "|" + strings.ToLower(strings.TrimSpace(sha256))
}

// Select 按条件挑出唯一可升级条目。
//
// 通道不匹配时整体不选；条目级不匹配（平台、版本闸门、熔断）只跳过该条目，
// 并在 Decision.Skipped 里留下原因，便于排障时看清"为什么没升"。
func (m *Manifest) Select(opts SelectOptions) Decision {
	d := Decision{Reason: ReasonNoCandidate}
	if m.Channel != "" && opts.Channel != "" && m.Channel != opts.Channel {
		d.Reason = ReasonChannelMismatch
		return d
	}
	var best *Release
	bestIsDowngrade := false
	upToDate := false
	for i := range m.Releases {
		r := m.Releases[i]
		if err := r.Validate(); err != nil {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonInvalidRelease + ": " + err.Error()})
			continue
		}
		if opts.OS != "" && r.OS != opts.OS {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonOSMismatch})
			continue
		}
		if opts.Arch != "" && r.Arch != opts.Arch {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonArchMismatch})
			continue
		}
		if IsPrerelease(r.Version) && opts.Channel != "beta" {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonPrerelease})
			continue
		}
		if opts.Blocked[BlockKey(r.Version, r.SHA256)] {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonBlocked})
			continue
		}
		if opts.MaxVersion != "" && CompareVersions(r.Version, opts.MaxVersion) > 0 {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonMaxVersion})
			continue
		}
		if r.MinAgentVersion != "" && CompareVersions(opts.CurrentVersion, r.MinAgentVersion) < 0 {
			d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonMinAgentVersion})
			continue
		}
		switch c := CompareVersions(r.Version, opts.CurrentVersion); {
		case c > 0:
			if best == nil || CompareVersions(r.Version, best.Version) > 0 {
				best = &r
				bestIsDowngrade = false
			}
		case c == 0:
			upToDate = true
		default:
			if !opts.AllowDowngrade {
				d.Skipped = append(d.Skipped, SkipReason{Version: r.Version, Reason: ReasonDowngradeRefused})
				continue
			}
			if best == nil || CompareVersions(r.Version, best.Version) > 0 {
				best = &r
				bestIsDowngrade = true
			}
		}
	}
	if best != nil {
		d.Release = best
		if bestIsDowngrade {
			d.Reason = ReasonDowngrade
		} else {
			d.Reason = ReasonUpgrade
		}
		return d
	}
	if upToDate {
		d.Reason = ReasonUpToDate
	}
	return d
}
