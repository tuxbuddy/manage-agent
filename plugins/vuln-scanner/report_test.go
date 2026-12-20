package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"github.com/tuxbuddy/manage-agent/plugins/vuln-scanner/config"
	"google.golang.org/protobuf/encoding/protowire"
)

// 分帧推送：小批量单帧；构造超限批量验证对半切；失败即停（不推后半批）。
func TestPushFindingsChunking(t *testing.T) {
	small := []trivyFinding{
		{VulnerabilityID: "CVE-2026-1", PackageName: "x/net", InstalledVersion: "v0.20.0", Severity: "HIGH"},
		{VulnerabilityID: "CVE-2026-2", PackageName: "lodash", InstalledVersion: "4.17.20", Severity: "MEDIUM"},
	}
	var pushed [][]byte
	frames, err := pushFindings("vuln_scanner", "v1.0.0", small, func(_ string, data []byte) error {
		pushed = append(pushed, data)
		return nil
	})
	if err != nil || frames != 1 || len(pushed) != 1 {
		t.Fatalf("small batch: frames=%d pushed=%d (err %v)", frames, len(pushed), err)
	}

	// 大批量：限制单帧大小逼出多帧（构造高熵 title 抬高压缩后体积）。
	big := make([]trivyFinding, 0, 4000)
	for i := 0; i < 4000; i++ {
		big = append(big, trivyFinding{
			VulnerabilityID: "CVE-2026-9999", PackageName: "pkg", InstalledVersion: "1.0.0",
			Severity: "LOW", Title: randomish(i) + randomish(i+7) + randomish(i+13) + randomish(i+29),
		})
	}
	pushed = nil
	frames, err = pushFindings("vuln_scanner", "v1.0.0", big, func(_ string, data []byte) error {
		if len(data) > sdk.MaxDataLen {
			t.Fatalf("frame %d exceeds MaxDataLen", len(pushed))
		}
		pushed = append(pushed, data)
		return nil
	})
	if err != nil || len(pushed) < 2 {
		t.Fatalf("big batch: frames=%d pushed=%d (err %v)", frames, len(pushed), err)
	}

	// 推送失败即停：第一帧失败后不再推。
	pushed = nil
	failFirst := true
	_, err = pushFindings("vuln_scanner", "v1.0.0", big, func(_ string, _ []byte) error {
		if failFirst {
			failFirst = false
			return errPushFailed
		}
		t.Fatal("second frame must not be pushed after failure (半批上报会误判 resolved)")
		return nil
	})
	if err == nil {
		t.Fatal("push failure should surface")
	}
}

type staticErr struct{}

func (staticErr) Error() string { return "push failed" }

var errPushFailed = staticErr{}

// 编码形态：zlib(proto PluginData{DataType:44})，解码回发现数组与控制面
// plugindata.DecodeTyped 的契约对齐。
func TestEncodeVulnFindingsRoundTrip(t *testing.T) {
	findings := []trivyFinding{
		{VulnerabilityID: "CVE-2026-1", CVEID: "CVE-2026-1", PackageName: "x/net",
			InstalledVersion: "v0.20.0", FixedVersion: "v0.23.0", Severity: "HIGH",
			Ecosystem: "/srv/app/go", Title: "flood"},
	}
	frame, err := encodeVulnFindings("vuln_scanner", "v1.0.0", findings)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("zlib reader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read: %v", err)
	}
	// proto 手解：field1 name / field2 version / field10 data_type(varint) /
	// field11 data(bytes)（与控制面 plugindata 测试的 wire 常量一致）。
	dataType, data := parsePluginData(t, raw)
	if dataType != vulnScanDataType {
		t.Fatalf("data_type = %d, want %d", dataType, vulnScanDataType)
	}
	var got []trivyFinding
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode findings json: %v", err)
	}
	if len(got) != 1 || got[0].PackageName != "x/net" || got[0].Severity != "HIGH" {
		t.Fatalf("round trip findings = %+v", got)
	}
}

// parsePluginData 从 proto 字节里取 data_type(field 10) 与 data(field 11)。
func parsePluginData(t *testing.T, raw []byte) (dataType uint64, data []byte) {
	t.Helper()
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			t.Fatal("consume tag failed")
		}
		raw = raw[n:]
		switch num {
		case 10:
			v, n := protowire.ConsumeVarint(raw)
			if n < 0 {
				t.Fatal("consume varint failed")
			}
			dataType = v
			raw = raw[n:]
		case 11:
			v, n := protowire.ConsumeBytes(raw)
			if n < 0 {
				t.Fatal("consume bytes failed")
			}
			data = v
			raw = raw[n:]
		default:
			n := protowire.ConsumeFieldValue(num, typ, raw)
			if n < 0 {
				t.Fatal("consume field failed")
			}
			raw = raw[n:]
		}
	}
	return dataType, data
}

// config.Load：默认值填充、roots 清洗、校验（MANAGE_PLUGIN_CONFIG 路径）。
func TestConfigLoadAndValidate(t *testing.T) {
	manifest := `name: vuln_scanner
vuln_scanner:
  enabled: true
  scan_roots:
    - "  /srv/app "
    - ""
`
	manifestPath := t.TempDir() + "/vuln_scanner.yml"
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", manifestPath)
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Name != "vuln_scanner" || cfg.VulnScanner.TrivyPath != config.DefaultTrivyPath ||
		cfg.VulnScanner.TimeoutSec != config.DefaultTimeoutSec {
		t.Fatalf("defaults = %+v", cfg)
	}
	if len(cfg.VulnScanner.ScanRoots) != 1 || cfg.VulnScanner.ScanRoots[0] != "/srv/app" {
		t.Fatalf("roots = %v", cfg.VulnScanner.ScanRoots)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// 开启但无扫描根 → 明确错误；相对路径拒绝。
	empty := t.TempDir() + "/empty.yml"
	if err := os.WriteFile(empty, []byte("vuln_scanner:\n  enabled: true\n"), 0o644); err != nil {
		t.Fatalf("write empty manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", empty)
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load empty: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("enabled without roots must fail")
	}
	relative := t.TempDir() + "/relative.yml"
	if err := os.WriteFile(relative, []byte("vuln_scanner:\n  enabled: true\n  scan_roots: [srv/app]\n"), 0o644); err != nil {
		t.Fatalf("write relative manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", relative)
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load relative: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative root must fail")
	}
	// 关闭态不校验（静默退出）。
	disabled := t.TempDir() + "/disabled.yml"
	if err := os.WriteFile(disabled, []byte("vuln_scanner:\n  enabled: false\n  scan_roots: [srv/app]\n"), 0o644); err != nil {
		t.Fatalf("write disabled manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", disabled)
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load disabled: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled config should skip validate: %v", err)
	}
}

// scanRoot：假 trivy 脚本回吐 fixture JSON，验证命令编排 + 解析映射 +
// 截断；无清单文件的非零退出 → unsupported。
func TestScanRoot(t *testing.T) {
	tmp := t.TempDir()
	fixture := `{"Results":[{"Target":"/srv/app/go.sum","Vulns":[
		{"VulnerabilityID":"CVE-2026-1111","PkgName":"golang.org/x/net","InstalledVersion":"v0.20.0","FixedVersion":"v0.23.0","Severity":"HIGH","Title":"flood"},
		{"VulnerabilityID":"GHSA-xxxx","PkgName":"lodash","InstalledVersion":"4.17.20","Severity":"MEDIUM"}
	]}]}`
	fixturePath := tmp + "/fixture.json"
	if err := os.WriteFile(fixturePath, []byte(fixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	fakeTrivy := tmp + "/trivy-fake"
	script := "#!/bin/sh\ncat " + fixturePath + "\n"
	if err := os.WriteFile(fakeTrivy, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake trivy: %v", err)
	}

	result, err := scanRoot(context.Background(), fakeTrivy, tmp, "/srv/app", 10*time.Second, 2000)
	if err != nil {
		t.Fatalf("scanRoot: %v", err)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(result.Findings))
	}
	first := result.Findings[0]
	if first.VulnerabilityID != "CVE-2026-1111" || first.PackageName != "golang.org/x/net" ||
		first.FixedVersion != "v0.23.0" || first.Severity != "HIGH" || first.Ecosystem != "/srv/app" {
		t.Fatalf("finding[0] = %+v", first)
	}
	if cveOf(result.Findings[1].VulnerabilityID) != "" {
		t.Fatal("GHSA id must not leak into cve_id")
	}

	// 截断：maxFindings=1 → 1 条 + truncated 标注。
	result, err = scanRoot(context.Background(), fakeTrivy, tmp, "/srv/app", 10*time.Second, 1)
	if err != nil || !result.Truncated || len(result.Findings) != 1 {
		t.Fatalf("truncated scan = %+v (err %v)", result, err)
	}

	// 无清单形态：脚本非零退出并吐 "no lockfile" → unsupported 不伪造。
	noLock := tmp + "/trivy-nolock"
	script2 := "#!/bin/sh\necho 'no lockfile found' >&2\nexit 1\n"
	if err := os.WriteFile(noLock, []byte(script2), 0o755); err != nil {
		t.Fatalf("write nolock trivy: %v", err)
	}
	result, err = scanRoot(context.Background(), noLock, tmp, "/srv/empty", 10*time.Second, 2000)
	if err != nil {
		t.Fatalf("nolock scanRoot: %v", err)
	}
	if result.Unsupported == "" || len(result.Findings) != 0 {
		t.Fatalf("nolock result = %+v", result)
	}
}

// randomish 高熵十六进制串（zlib 压不动，逼出分帧路径）。
func randomish(i int) string {
	binary := fmt.Sprintf("%b%b%b%b", i*2654435761, i*40503, i^0xdeadbeef, i*i)
	return fmt.Sprintf("%s%016x", binary, i*97)
}
