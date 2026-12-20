// oscap.go — OpenSCAP 引擎（D1 决策：oscap+SSG 优先，RHEL 系主场；
// OpenCloudOS 9 官方仓提供 openscap+scap-security-guide）。
//
// 探测原则照 ebpf-sensor：实测不猜——oscap 二进制存在且 SSG datastream
// 可读才算可用；datastream 按 /etc/os-release 映射候选文件名 + glob 兜底
// （OpenCloudOS/openEuler 等非上游标准命名），全部落空 = 引擎不可用
// （auto 模式回落 Lynis；显式 oscap = 结构化 unsupported exit，不伪造扫描）。
//
// 扫描 = `oscap xccdf eval --profile <cis> --results <cache>/results.xml
// <ds>`，退出码 0（全过）/2（有失败项）都算扫描完成；1 = 执行错误。
// 结果 XML 用 token 流解析（只取 result="fail"），title/severity 从同文档
// Rule 定义索引补齐——对未知嵌套与命名空间鲁棒，不依赖版本细节。
package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// oscapEngine 引擎标识（与控制面 engine 白名单一致）。
const oscapEngine = "oscap"

// defaultSSGDir 各发行版 scap-security-guide 内容目录（RHEL 系与 Debian 系
// 布局一致；非标准布局走 ssg_datastream 显式配置或 glob 兜底）。
const defaultSSGDir = "/usr/share/xml/scap/ssg/content"

// defaultOscapProfiles 默认 CIS profile 候选（按序试跑，SSG 版本间命名
// 存在差异：0.1.8x 用 cis 聚合 + cis_server_l1；老版本是 cis_level1_server
// /common。oscap 支持 id 后缀匹配，候选可用短名）。
var defaultOscapProfiles = []string{
	"xccdf_org.ssgproject.content_profile_cis",
	"xccdf_org.ssgproject.content_profile_cis_server_l1",
	"xccdf_org.ssgproject.content_profile_cis_level1_server",
	"xccdf_org.ssgproject.content_profile_common",
}

// probeOscap 探测 oscap 引擎：返回可用时的 datastream 路径。
func probeOscap(oscapPath, ssgDatastream string) (string, bool) {
	if ssgDatastream != "" {
		// 显式指定：只认这个文件，不做自动探测（探不读 = 引擎不可用）。
		if fileReadable(ssgDatastream) {
			return ssgDatastream, true
		}
		return "", false
	}
	if _, err := os.Stat(oscapPath); err != nil {
		return "", false
	}
	id, versionID, err := osRelease()
	if err != nil {
		return "", false
	}
	for _, name := range ssgDatastreamCandidates(id, versionID) {
		p := filepath.Join(defaultSSGDir, name)
		if fileReadable(p) {
			return p, true
		}
	}
	// glob 兜底：内容文件名含发行版 id（opencloudos / openeuler / anolisos
	// 等非上游标准命名）；同 id 多个文件取字典序最大（≈最新主版本）。
	matches, _ := filepath.Glob(filepath.Join(defaultSSGDir, "ssg-*"+id+"*-ds.xml"))
	if len(matches) > 0 {
		sort.Strings(matches)
		return matches[len(matches)-1], true
	}
	return "", false
}

// ssgDatastreamCandidates 按 os-release 的 ID/VERSION_ID 给出候选文件名
// （有序，首个存在者胜出）。ubuntu 用 24.04→ubuntu2404 紧凑拼法；EL 兼容
// 系有发行版专属 content（Rocky 实测只发 ssg-rl9-ds.xml，无 rocky9 名——
// 用错内容会 CPE 不匹配导致全部 notapplicable），故全名+短名都试，末尾
// 统一追加 rhel 主版本兜底。
func ssgDatastreamCandidates(id, versionID string) []string {
	major := versionID
	if i := strings.Index(major, "."); i > 0 {
		major = major[:i]
	}
	// 发行版 → [全名, 短名]（短名按 ComplianceAsCode 产品命名实测补齐）。
	shortByDistro := map[string][]string{
		"rhel":       {"rhel"},
		"centos":     {"centos"},
		"rocky":      {"rocky", "rl"},
		"almalinux":  {"almalinux", "al"},
		"ol":         {"ol"},
		"openeuler":  {"openeuler"},
		"opencloudos": {"opencloudos"},
		"anolis":     {"anolisos"},
		"anolisos":   {"anolisos"},
	}
	var names []string
	if id == "ubuntu" {
		names = append(names, "ssg-ubuntu"+strings.Replace(versionID, ".", "", 1)+"-ds.xml")
	} else if bases, ok := shortByDistro[id]; ok && major != "" {
		for _, base := range bases {
			names = append(names, "ssg-"+base+major+"-ds.xml")
		}
	}
	if id != "rhel" && major != "" {
		names = append(names, "ssg-rhel"+major+"-ds.xml")
	}
	return names
}

// osRelease 解析 /etc/os-release 的 ID 与 VERSION_ID。
func osRelease() (id, versionID string, err error) {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", "", fmt.Errorf("read /etc/os-release: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			versionID = v
		}
	}
	if id == "" {
		return "", "", errors.New("/etc/os-release missing ID")
	}
	return id, versionID, nil
}

// scanOscap 执行一轮 CIS 评估：按序试跑 profile 候选（首个能跑通的胜出，
// profile 不存在回落下一个），只收集 result=fail 的条目。
func scanOscap(ctx context.Context, oscapPath, datastream, cacheDir string,
	profiles []string, timeout time.Duration,
) ([]BaselineFinding, error) {
	if len(profiles) == 0 {
		profiles = defaultOscapProfiles
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("ensure cache dir: %w", err)
	}
	resultsFile := filepath.Join(cacheDir, "oscap-results.xml")

	var lastErr error
	for _, profile := range profiles {
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		cmd := exec.CommandContext(runCtx, oscapPath, "xccdf", "eval",
			"--profile", profile, "--results", resultsFile, datastream)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		cancel()
		if err != nil {
			// profile 不存在（SSG 版本差异）→ 试下一个候选。
			if isProfileNotFound(err, stderr.String(), profile) {
				lastErr = err
				continue
			}
			// oscap 退出码 2 = 存在规则失败项：正常完成（继续解析 results）。
			// 其余非零退出码才是执行错误。
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				return nil, fmt.Errorf("oscap eval (profile=%s): %w; stderr: %s",
					profile, err, tailRunes(stderr.String(), 400))
			}
		}
		data, readErr := os.ReadFile(resultsFile)
		if readErr != nil {
			return nil, fmt.Errorf("read oscap results: %w", readErr)
		}
		findings, parseErr := parseOscapResults(data)
		if parseErr != nil {
			return nil, parseErr
		}
		return findings, nil
	}
	return nil, fmt.Errorf("no usable oscap profile (last err: %v)", lastErr)
}

// isProfileNotFound 识别 oscap 的「profile 不存在」错误（退出码 1）——
// 这是候选序列的预期回落，不是扫描失败。实测文案（openscap 1.3.16）：
// `No profile matching suffix "…" was found.`；老版本口径 "not found"。
func isProfileNotFound(err error, stderr, profile string) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		return false
	}
	if !strings.Contains(stderr, profile) {
		return false
	}
	return strings.Contains(stderr, "No profile matching") || strings.Contains(stderr, "not found")
}

// parseOscapResults token 流解析 oscap results XML：rule-result(result=fail)
// 产出发现；title/severity 从 Rule 定义索引补齐（rule-result 自身缺 title）。
// 不做 schema 级绑定，兼容 XCCDF 1.1/1.2 与各 SSG 版本的命名空间差异。
func parseOscapResults(data []byte) ([]BaselineFinding, error) {
	type ruleDef struct{ title, severity, rationale string }
	rules := map[string]ruleDef{}
	var findings []BaselineFinding

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = charsetPassThrough

	var (
		curRuleID       string
		curRule         ruleDef
		inRuleTitle     bool
		inRuleRationale bool
		rrID            string
		rrSeverity      string
		rrResult        string
		inRuleResult    bool
		inResultText    bool
		resultBuf       strings.Builder
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode results xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "Rule":
				curRule = ruleDef{}
				// XCCDF 1.2 用小写 id（openscap 1.3.16 实测），兼容旧式 Id。
				curRuleID = firstNonEmpty(attrVal(t, "id"), attrVal(t, "Id"))
				curRule.severity = oscapSeverity(attrVal(t, "severity"))
			case "rule-result":
				rrID, rrSeverity, rrResult = "", "", ""
				inRuleResult = true
				rrID = attrVal(t, "idref")
				rrSeverity = oscapSeverity(attrVal(t, "severity"))
			case "result":
				// XCCDF 1.2 结果里 result 是 rule-result 的子元素而非属性
				//（openscap 1.3.16 实测），结果文本经 CharData 采集。
				if inRuleResult {
					inResultText = true
					resultBuf.Reset()
				}
			case "title":
				if curRuleID != "" && curRule.title == "" {
					inRuleTitle = true
				}
			case "rationale":
				if curRuleID != "" {
					inRuleRationale = true
				}
			}
		case xml.CharData:
			if inRuleTitle {
				curRule.title += string(t)
			}
			if inRuleRationale {
				curRule.rationale += string(t)
			}
			if inResultText {
				resultBuf.WriteString(string(t))
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "title":
				inRuleTitle = false
			case "rationale":
				inRuleRationale = false
			case "result":
				if inResultText {
					rrResult = strings.TrimSpace(resultBuf.String())
					inResultText = false
				}
			case "Rule":
				if curRuleID != "" {
					rules[curRuleID] = curRule
					curRuleID = ""
				}
			case "rule-result":
				if rrID != "" && rrResult == "fail" {
					def := rules[rrID]
					sev := def.severity
					if sev == "" || sev == sevUnknown {
						sev = rrSeverity
					}
					if sev == "" {
						sev = sevUnknown
					}
					id := shortRuleID(rrID)
					findings = append(findings, BaselineFinding{
						BaselineID:  id,
						Title:       firstNonEmpty(strings.TrimSpace(def.title), id),
						Severity:    sev,
						Engine:      oscapEngine,
						Remediation: strings.TrimSpace(def.rationale),
					})
				}
				rrID, rrSeverity, rrResult = "", "", ""
				inRuleResult = false
			}
		}
	}
	return findings, nil
}

// oscapSeverity 把 XCCDF 的 low|medium|high|unknown 映射到控制面口径。
func oscapSeverity(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "high":
		return sevHigh
	case "medium":
		return sevMedium
	case "low":
		return "LOW"
	default:
		return sevUnknown
	}
}

// shortRuleID 去掉 SSG 规则 id 的固定前缀，行内展示可读。
func shortRuleID(id string) string {
	const prefix = "xccdf_org.ssgproject.content_rule_"
	return strings.TrimPrefix(id, prefix)
}

// attrVal 取 StartElement 的本地名属性值（命名空间无关）。
func attrVal(el xml.StartElement, local string) string {
	for _, a := range el.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// fileReadable 文件存在且可读（datastream 探测）。
func fileReadable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// tailRunes 截取字符串尾部（stderr 摘要进错误信息，防爆量）。
func tailRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// charsetPassThrough 忽略 XML 声明的编码（SSG 内容恒为 UTF-8 字节，
// 但声明头五花八门；Go 内置只支持 utf-8/us-ascii，宽松解析需要透传）。
func charsetPassThrough(charset string, input io.Reader) (io.Reader, error) {
	return input, nil
}
