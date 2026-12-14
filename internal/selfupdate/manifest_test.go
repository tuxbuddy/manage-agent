package selfupdate

import (
	"encoding/json"
	"strings"
	"testing"
)

// testRelease 造一个字段齐全的合法条目。
func testRelease(version string) Release {
	return Release{
		Version:   version,
		OS:        "linux",
		Arch:      "arm64",
		URL:       "https://dl.example.com/tuxbuddy/manage-agent/" + version + "/manage-agent-linux-arm64",
		SHA256:    strings.Repeat("a", 64),
		Size:      1024,
		Signature: "c2lnbmF0dXJl",
		KeyID:     "3f2a91c0b7d45e68",
	}
}

func TestParseManifest_RejectsUnknownSchema(t *testing.T) {
	bad, _ := json.Marshal(map[string]any{"schema": "other/v9", "releases": []any{}})
	if _, err := ParseManifest(bad); err == nil {
		t.Fatal("expected error for unknown schema")
	}
	if _, err := ParseManifest([]byte("not json")); err == nil {
		t.Fatal("expected error for malformed json")
	}
	ok, _ := json.Marshal(map[string]any{"schema": ManifestSchema, "channel": "stable", "releases": []any{}})
	m, err := ParseManifest(ok)
	if err != nil {
		t.Fatalf("parse ok manifest: %v", err)
	}
	if m.Channel != "stable" {
		t.Fatalf("channel = %q", m.Channel)
	}
}

func TestReleaseValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Release)
		wantErr bool
	}{
		{"ok", func(*Release) {}, false},
		{"missing sha256", func(r *Release) { r.SHA256 = "" }, true},
		{"blank sha256", func(r *Release) { r.SHA256 = "   " }, true},
		{"short sha256", func(r *Release) { r.SHA256 = "abc" }, true},
		{"non hex sha256", func(r *Release) { r.SHA256 = strings.Repeat("z", 64) }, true},
		{"missing signature", func(r *Release) { r.Signature = "" }, true},
		{"non base64 signature", func(r *Release) { r.Signature = "!!!!" }, true},
		{"missing key id", func(r *Release) { r.KeyID = "" }, true},
		{"missing url", func(r *Release) { r.URL = "" }, true},
		{"http url allowed", func(r *Release) { r.URL = "http://dl.example.com/a" }, false},
		{"ftp url", func(r *Release) { r.URL = "ftp://dl.example.com/a" }, true},
		{"missing version", func(r *Release) { r.Version = "" }, true},
	}
	for _, c := range cases {
		r := testRelease("0.3.0")
		c.mutate(&r)
		err := r.Validate()
		if (err != nil) != c.wantErr {
			t.Fatalf("%s: Validate() error = %v, wantErr %v", c.name, err, c.wantErr)
		}
	}
}

func TestCanonicalBytes_Stable(t *testing.T) {
	r := testRelease("0.3.0")
	a, err := r.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("canonical bytes not stable:\n%s\n%s", a, b)
	}

	// 同一逻辑条目经由 JSON 往返后必须产出同样的签名原文（字段顺序无关）。
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed Release
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	c, err := parsed.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(c) {
		t.Fatalf("canonical bytes differ after json round trip:\n%s\n%s", a, c)
	}
}

func TestManifestSelect(t *testing.T) {
	rel := func(v string) Release { return testRelease(v) }
	m := &Manifest{Schema: ManifestSchema, Channel: "stable", Releases: []Release{rel("0.3.0"), rel("0.2.0")}}

	d := m.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release == nil || d.Release.Version != "0.3.0" || d.Reason != ReasonUpgrade {
		t.Fatalf("expected upgrade to 0.3.0, got %+v", d)
	}

	d = m.Select(SelectOptions{CurrentVersion: "0.3.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release != nil || d.Reason != ReasonUpToDate {
		t.Fatalf("expected up_to_date, got %+v", d)
	}

	d = m.Select(SelectOptions{CurrentVersion: "0.3.0", Channel: "beta", OS: "linux", Arch: "arm64"})
	if d.Release != nil || d.Reason != ReasonChannelMismatch {
		t.Fatalf("expected channel_mismatch, got %+v", d)
	}

	d = m.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "amd64"})
	if d.Release != nil {
		t.Fatalf("expected no candidate for arch mismatch, got %+v", d)
	}
	if len(d.Skipped) == 0 || d.Skipped[0].Reason != ReasonArchMismatch {
		t.Fatalf("expected arch_mismatch skip, got %+v", d.Skipped)
	}

	// 版本上限闸门。
	d = m.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64", MaxVersion: "0.2.5"})
	if d.Release != nil {
		t.Fatalf("expected no candidate above max version, got %+v", d)
	}

	// 熔断。
	d = m.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64",
		Blocked: map[string]bool{BlockKey("0.3.0", strings.Repeat("a", 64)): true}})
	if d.Release != nil {
		t.Fatalf("expected blocked release to be skipped, got %+v", d)
	}

	// 降级默认拒绝。
	d = m.Select(SelectOptions{CurrentVersion: "0.9.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release != nil {
		t.Fatalf("expected downgrade refused, got %+v", d)
	}
	d = m.Select(SelectOptions{CurrentVersion: "0.9.0", Channel: "stable", OS: "linux", Arch: "arm64", AllowDowngrade: true})
	if d.Release == nil || d.Release.Version != "0.3.0" || d.Reason != ReasonDowngrade {
		t.Fatalf("expected downgrade to 0.3.0, got %+v", d)
	}

	// 无效条目被跳过而不是被采用。
	bad := testRelease("0.4.0")
	bad.SHA256 = ""
	m2 := &Manifest{Schema: ManifestSchema, Channel: "stable", Releases: []Release{bad, rel("0.3.0")}}
	d = m2.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release == nil || d.Release.Version != "0.3.0" {
		t.Fatalf("expected valid release to win, got %+v", d)
	}
	if len(d.Skipped) == 0 || !strings.HasPrefix(d.Skipped[0].Reason, ReasonInvalidRelease) {
		t.Fatalf("expected invalid_release skip, got %+v", d.Skipped)
	}

	// min_agent_version 闸门。
	need := testRelease("0.5.0")
	need.MinAgentVersion = "0.4.0"
	m3 := &Manifest{Schema: ManifestSchema, Channel: "stable", Releases: []Release{need}}
	d = m3.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release != nil {
		t.Fatalf("expected min_agent_version gate, got %+v", d)
	}

	// 预发布版本只在 beta 通道可选。
	pre := testRelease("0.6.0-alpha")
	stableManifest := &Manifest{Schema: ManifestSchema, Channel: "stable", Releases: []Release{pre}}
	d = stableManifest.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "stable", OS: "linux", Arch: "arm64"})
	if d.Release != nil {
		t.Fatalf("expected prerelease skipped on stable, got %+v", d)
	}
	betaManifest := &Manifest{Schema: ManifestSchema, Channel: "beta", Releases: []Release{pre}}
	d = betaManifest.Select(SelectOptions{CurrentVersion: "0.2.0", Channel: "beta", OS: "linux", Arch: "arm64"})
	if d.Release == nil {
		t.Fatalf("expected prerelease selectable on beta, got %+v", d)
	}
}
