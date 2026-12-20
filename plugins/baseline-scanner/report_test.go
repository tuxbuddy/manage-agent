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
	"github.com/tuxbuddy/manage-agent/plugins/baseline-scanner/config"
	"google.golang.org/protobuf/encoding/protowire"
)

// 分帧推送：小批量单帧；构造超限批量验证对半切；失败即停（不推后半批）。
func TestPushFindingsChunking(t *testing.T) {
	small := []BaselineFinding{
		{BaselineID: "no_loginable_accounts_root", Title: "只有 root 可登录", Severity: sevHigh, Engine: oscapEngine},
		{BaselineID: "AUTH-9283", Title: "设置密码最小长度", Severity: sevMedium, Engine: lynisEngine},
	}
	var pushed [][]byte
	frames, err := pushBaselineFindings("baseline-scanner", "v1.0.0", "oscap", small, func(_ string, data []byte) error {
		pushed = append(pushed, data)
		return nil
	})
	if err != nil || frames != 1 || len(pushed) != 1 {
		t.Fatalf("small batch: frames=%d pushed=%d (err %v)", frames, len(pushed), err)
	}

	// 零发现：推一帧空批次（控制面按 attr.engine 圈定「全量清白」范围）。
	pushed = nil
	frames, err = pushBaselineFindings("baseline-scanner", "v1.0.0", "lynis", nil, func(_ string, data []byte) error {
		pushed = append(pushed, data)
		return nil
	})
	if err != nil || frames != 1 || len(pushed) != 1 {
		t.Fatalf("empty batch: frames=%d pushed=%d (err %v)", frames, len(pushed), err)
	}
	dataType, _, body := parsePluginData(t, decodeZlib(t, pushed[0]))
	if dataType != baselineScanDataType {
		t.Fatalf("empty batch data_type = %d", dataType)
	}
	var decoded []BaselineFinding
	if err := json.Unmarshal(body, &decoded); err != nil || len(decoded) != 0 {
		t.Fatalf("empty batch body = %s (err %v)", body, err)
	}

	// 大批量：限制单帧大小逼出多帧（构造高熵 title 抬高压缩后体积）。
	big := make([]BaselineFinding, 0, 4000)
	for i := 0; i < 4000; i++ {
		big = append(big, BaselineFinding{
			BaselineID: "rule_x", Title: randomish(i) + randomish(i+7) + randomish(i+13) + randomish(i+29),
			Severity: sevMedium, Engine: oscapEngine,
		})
	}
	pushed = nil
	frames, err = pushBaselineFindings("baseline-scanner", "v1.0.0", "oscap", big, func(_ string, data []byte) error {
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
	_, err = pushBaselineFindings("baseline-scanner", "v1.0.0", "oscap", big, func(_ string, _ []byte) error {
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

// 编码形态：zlib(proto PluginData{DataType:45})，解码回发现数组与控制面
// plugindata.DecodeTyped 的契约对齐。
func TestEncodeBaselineFindingsRoundTrip(t *testing.T) {
	findings := []BaselineFinding{
		{BaselineID: "accounts_password_minlen_login_defs", Title: "Set Password Minimum Length",
			Severity: sevMedium, Engine: oscapEngine, Remediation: "set minlen >= 8"},
	}
	frame, err := encodeBaselineFindings("baseline-scanner", "v1.0.0", "oscap", findings)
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
	dataType, name, data := parsePluginData(t, raw)
	if dataType != baselineScanDataType {
		t.Fatalf("data_type = %d, want %d", dataType, baselineScanDataType)
	}
	if name != "baseline-scanner" {
		t.Fatalf("plugin name = %q, want baseline-scanner（控制面校验逐字一致）", name)
	}
	var got []BaselineFinding
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode findings json: %v", err)
	}
	if len(got) != 1 || got[0].BaselineID != "accounts_password_minlen_login_defs" || got[0].Severity != sevMedium {
		t.Fatalf("round trip findings = %+v", got)
	}
}

// decodeZlib 解压一个推送帧（zlib(proto PluginData)）。
func decodeZlib(t *testing.T, frame []byte) []byte {
	t.Helper()
	zr, err := zlib.NewReader(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("zlib reader: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read: %v", err)
	}
	return raw
}

// parsePluginData 从 proto 字节里取 plugin name(field 1) / data_type(field 10)
// 与 data(field 11)。
func parsePluginData(t *testing.T, raw []byte) (dataType uint64, name string, data []byte) {
	t.Helper()
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			t.Fatal("consume tag failed")
		}
		raw = raw[n:]
		switch num {
		case 1:
			v, n := protowire.ConsumeString(raw)
			if n < 0 {
				t.Fatal("consume string failed")
			}
			name = v
			raw = raw[n:]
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
	return dataType, name, data
}

// config.Load：默认值填充、profile 清洗、engine 白名单（MANAGE_PLUGIN_CONFIG 路径）。
func TestConfigLoadAndValidate(t *testing.T) {
	manifest := `name: baseline-scanner
baseline_scanner:
  enabled: true
  engine: auto
  scan_profiles:
    - " xccdf_org.ssgproject.content_profile_cis "
    - ""
`
	manifestPath := t.TempDir() + "/baseline_scanner.yml"
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", manifestPath)
	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Name != "baseline-scanner" || cfg.BaselineScanner.LynisPath != config.DefaultLynisPath ||
		cfg.BaselineScanner.TimeoutSec != config.DefaultTimeoutSec ||
		cfg.BaselineScanner.MaxFindingsPerScan != config.DefaultMaxFindings {
		t.Fatalf("defaults = %+v", cfg)
	}
	if len(cfg.BaselineScanner.ScanProfiles) != 1 ||
		cfg.BaselineScanner.ScanProfiles[0] != "xccdf_org.ssgproject.content_profile_cis" {
		t.Fatalf("profiles = %v", cfg.BaselineScanner.ScanProfiles)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// engine 拼错 → 明确错误（不该静默落 auto）。
	bad := t.TempDir() + "/bad.yml"
	if err := os.WriteFile(bad, []byte("baseline_scanner:\n  enabled: true\n  engine: opencv\n"), 0o644); err != nil {
		t.Fatalf("write bad manifest: %v", err)
	}
	t.Setenv("MANAGE_PLUGIN_CONFIG", bad)
	cfg, err = config.Load()
	if err != nil {
		t.Fatalf("load bad: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown engine must fail")
	}
}

// lynis report 解析：ID 在首段（3.1.7 CentOS 7 实跑校准）、warning→HIGH /
// suggestion→MEDIUM、category 前缀、建议段取首个非 "-"、去重。
func TestParseLynisReport(t *testing.T) {
	report := "" +
		"warning[]=GEN-0010|This version 7 is marked end-of-life as of 2024-06-30|-|-|\n" +
		"suggestion[]=AUTH-9283|Set a minimum password length|-|Use pam_pwquality minlen=8|\n" +
		"suggestion[]=AUTH-9283|Set a minimum password length|-|Use pam_pwquality minlen=8|\n" + // 重复
		"suggestion[]=KRNL-6000|One or more sysctl values differ from the scan profile||Change sysctl value or disable test (skip-test=KRNL-6000:<sysctl-key>)|\n" +
		"suggestion[]=SHLL-6220|Configure umask in /etc/profile|-|-|\n" +
		"performed[]=120\n" +
		"this_is_not_a_finding[]=x\n"
	findings := parseLynisReport([]byte(report))
	if len(findings) != 4 {
		t.Fatalf("findings = %d, want 4 (dup collapsed)", len(findings))
	}
	first := findings[0]
	if first.Severity != sevHigh || first.BaselineID != "GEN-0010" ||
		first.Title != "This version 7 is marked end-of-life as of 2024-06-30" ||
		first.Category != "GEN" || first.Engine != lynisEngine || first.Remediation != "" {
		t.Fatalf("finding[0] = %+v", first)
	}
	second := findings[1]
	if second.BaselineID != "AUTH-9283" || second.Category != "AUTH" ||
		second.Remediation != "Use pam_pwquality minlen=8" {
		t.Fatalf("finding[1] = %+v", second)
	}
	// 第 3 段为空时取第 4 段建议。
	third := findings[2]
	if third.BaselineID != "KRNL-6000" ||
		third.Remediation != "Change sysctl value or disable test (skip-test=KRNL-6000:<sysctl-key>)" {
		t.Fatalf("finding[2] = %+v", third)
	}
	// 全 "-" 无建议 → remediation 空。
	if findings[3].Remediation != "" || findings[3].Category != "SHLL" {
		t.Fatalf("finding[3] = %+v", findings[3])
	}
}

// oscap results XML 解析：只取 fail、title/severity 从 Rule 定义补齐、
// id 前缀裁剪、命名空间/未知元素鲁棒。
func TestParseOscapResults(t *testing.T) {
	xmlDoc := `<?xml version="1.0" encoding="UTF-8"?>
<cdf:Benchmark xmlns:cdf="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.ssgproject.content_benchmark_RHEL-9">
  <cdf:Title>Test Benchmark</cdf:Title>
  <cdf:Group id="xccdf_org.ssgproject.content_group_accounts">
    <cdf:title>Group Title</cdf:title>
    <cdf:Rule id="xccdf_org.ssgproject.content_rule_accounts_password_minlen_login_defs" severity="medium">
      <cdf:title>Set Password Minimum Length in login.defs</cdf:title>
      <cdf:rationale>Password minimum length reduces brute-force surface.</cdf:rationale>
    </cdf:Rule>
    <cdf:Rule id="xccdf_org.ssgproject.content_rule_accounts_umask" severity="low">
      <cdf:title>Set Default umask</cdf:title>
    </cdf:Rule>
    <cdf:Rule id="xccdf_org.ssgproject.content_rule_no_pass_root" severity="high">
      <cdf:title>Direct root Logins Not Allowed</cdf:title>
    </cdf:Rule>
  </cdf:Group>
  <cdf:TestResult id="xccdf_org.open-scap_testresult_x">
    <cdf:profile idref="xccdf_org.ssgproject.content_profile_cis"/>
    <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_accounts_password_minlen_login_defs" severity="medium">
      <cdf:result>fail</cdf:result>
    </cdf:rule-result>
    <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_accounts_umask" severity="low">
      <cdf:result>pass</cdf:result>
    </cdf:rule-result>
    <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_no_pass_root" severity="high">
      <cdf:result>fail</cdf:result>
    </cdf:rule-result>
    <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_undefined_rule" severity="low">
      <cdf:result>fail</cdf:result>
    </cdf:rule-result>
    <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_accounts_password_minlen_login_defs" severity="medium">
      <cdf:result>notchecked</cdf:result>
    </cdf:rule-result>
  </cdf:TestResult>
</cdf:Benchmark>`
	findings, err := parseOscapResults([]byte(xmlDoc))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want 3 (pass/notchecked 除外)", len(findings))
	}
	first := findings[0]
	if first.BaselineID != "accounts_password_minlen_login_defs" ||
		first.Title != "Set Password Minimum Length in login.defs" ||
		first.Severity != sevMedium || first.Engine != oscapEngine ||
		first.Remediation != "Password minimum length reduces brute-force surface." {
		t.Fatalf("finding[0] = %+v", first)
	}
	// Rule 定义缺席的 fail → id 兜底、severity 回落 rule-result 属性，不丢发现。
	last := findings[2]
	if last.BaselineID != "undefined_rule" || last.Severity != "LOW" || last.Title == "" {
		t.Fatalf("finding[2] = %+v", last)
	}
}

// datastream 候选序列：ubuntu 紧凑拼法、EL 系全名+短名（Rocky 实测只发
// ssg-rl9 短名）+ rhel 兜底。
func TestSSGDatastreamCandidates(t *testing.T) {
	if got := ssgDatastreamCandidates("ubuntu", "24.04"); got[0] != "ssg-ubuntu2404-ds.xml" {
		t.Fatalf("ubuntu candidates = %v", got)
	}
	got := ssgDatastreamCandidates("rocky", "9.5")
	if got[0] != "ssg-rocky9-ds.xml" || got[1] != "ssg-rl9-ds.xml" || got[len(got)-1] != "ssg-rhel9-ds.xml" {
		t.Fatalf("rocky candidates = %v", got)
	}
	got = ssgDatastreamCandidates("opencloudos", "9.6")
	if got[0] != "ssg-opencloudos9-ds.xml" || got[len(got)-1] != "ssg-rhel9-ds.xml" {
		t.Fatalf("opencloudos candidates = %v", got)
	}
	if got := ssgDatastreamCandidates("rhel", "9"); got[0] != "ssg-rhel9-ds.xml" || len(got) != 1 {
		t.Fatalf("rhel candidates = %v", got)
	}
}

// selectEngine：auto 下 oscap 显式钉死引擎时探测失败不回落 Lynis（静默换
// 引擎违背配置语义），auto 才回落。
func TestSelectEngine(t *testing.T) {
	cfg := &config.Config{Name: "baseline-scanner"}
	cfg.BaselineScanner = config.BaselineScannerConfig{
		Enabled: true, Engine: "oscap",
		OscapPath: t.TempDir() + "/missing-oscap",
		LynisPath: t.TempDir() + "/missing-lynis",
		CacheDir:  t.TempDir(), TimeoutSec: 10, MaxFindingsPerScan: 100,
	}
	if engine, _ := selectEngine(cfg); engine != "" {
		t.Fatalf("engine=oscap missing must be unsupported, got %q", engine)
	}
	cfg.BaselineScanner.Engine = "auto"
	// auto + 双缺席 → 空（结构化 unsupported 语义由 main 落 exit 1）。
	if engine, _ := selectEngine(cfg); engine != "" {
		t.Fatalf("auto with no engines must be empty, got %q", engine)
	}

	// auto + Lynis 在位 → 兜底生效；engine=lynis 显式时同理。
	lynisDir := t.TempDir()
	lynisPath := lynisDir + "/lynis"
	if err := os.WriteFile(lynisPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake lynis: %v", err)
	}
	cfg.BaselineScanner.LynisPath = lynisPath
	cfg.BaselineScanner.CacheDir = lynisDir
	if engine, ds := selectEngine(cfg); engine != lynisEngine || ds != "" {
		t.Fatalf("auto fallback = (%q,%q)", engine, ds)
	}
	_ = context.Background()
	_ = time.Second
}

// randomish 高熵十六进制串（zlib 压不动，逼出分帧路径）。
func randomish(i int) string {
	binary := fmt.Sprintf("%b%b%b%b", i*2654435761, i*40503, i^0xdeadbeef, i*i)
	return fmt.Sprintf("%s%016x", binary, i*97)
}
