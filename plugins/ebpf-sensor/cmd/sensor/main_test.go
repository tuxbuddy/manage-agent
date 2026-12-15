package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/emit"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/overhead"
)

// readRecords 解析发射器写出的 JSON Lines。
func readRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("bad JSON line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// TestGateLocalPolicyDenied 命中 deny_actions 时拒绝并落 DENIED_BY_LOCAL_POLICY 审计。
func TestGateLocalPolicyDenied(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	yaml := "policy:\n  enable: true\n  version: v-test\n  deny_actions:\n    - diagnosis.probe\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	em := emit.New(&buf, "", "node-1")
	err := gateLocalPolicy(path, em, []string{"offcpu", "profile"})
	if err == nil {
		t.Fatal("deny_actions 命中应拒绝")
	}
	if !strings.Contains(err.Error(), policy.RejectionPrefix) {
		t.Fatalf("拒绝消息应带稳定前缀 %q: %v", policy.RejectionPrefix, err)
	}
	recs := readRecords(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("应落 1 条审计记录: %v", recs)
	}
	rec := recs[0]
	if rec["record"] != "probe.status" || rec["phase"] != "denied" {
		t.Fatalf("审计记录 = %v", rec)
	}
	if rec["action"] != "diagnosis.probe" {
		t.Fatalf("action = %v", rec["action"])
	}
	if reason, _ := rec["reason"].(string); !strings.Contains(reason, policy.RejectionPrefix) {
		t.Fatalf("reason 应含 DENIED_BY_LOCAL_POLICY: %v", rec["reason"])
	}
}

// TestGateLocalPolicyAllow 策略关闭（enable=false）或未命中黑名单时放行并留痕。
func TestGateLocalPolicyAllow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("policy:\n  enable: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	em := emit.New(&buf, "", "node-1")
	if err := gateLocalPolicy(path, em, []string{"sched"}); err != nil {
		t.Fatalf("策略关闭应放行: %v", err)
	}
	recs := readRecords(t, &buf)
	if len(recs) != 1 || recs[0]["phase"] != "policy-checked" {
		t.Fatalf("放行应留 policy-checked 审计: %v", recs)
	}
}

// TestGateLocalPolicyFailClosed 策略文件缺失/损坏时 fail closed（拒绝执行）。
func TestGateLocalPolicyFailClosed(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	em := emit.New(&buf, "", "node-1")
	// 缺失。
	err := gateLocalPolicy(filepath.Join(dir, "missing.yaml"), em, []string{"sched"})
	if err == nil || !strings.Contains(err.Error(), policy.RejectionPrefix) {
		t.Fatalf("文件缺失应拒绝: %v", err)
	}
	// 语法损坏（YAML 解析失败）。
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("policy: [unclosed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gateLocalPolicy(bad, em, []string{"sched"}); err == nil ||
		!strings.Contains(err.Error(), policy.RejectionPrefix) {
		t.Fatalf("损坏配置应拒绝: %v", err)
	}
	// 语义非法（enable=true 但配置非法）：引擎 fail closed → 一律拒绝。
	illegal := filepath.Join(dir, "illegal.yaml")
	if err := os.WriteFile(illegal, []byte("policy:\n  enable: true\n  max_timeout_sec: -1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := gateLocalPolicy(illegal, em, []string{"sched"}); err == nil ||
		!strings.Contains(err.Error(), policy.RejectionPrefix) {
		t.Fatalf("非法策略应 fail closed: %v", err)
	}
	recs := readRecords(t, &buf)
	for _, rec := range recs {
		if rec["phase"] != "denied" {
			t.Fatalf("fail-closed 记录应为 denied: %v", rec)
		}
	}
}

// TestParseProbeList 探针列表解析（回归护栏）。
func TestParseProbeList(t *testing.T) {
	got := parseProbeList("offcpu, profile")
	if len(got) != 2 || got[0] != "offcpu" || got[1] != "profile" {
		t.Fatalf("parseProbeList = %v", got)
	}
	if all := parseProbeList("all"); len(all) < 9 {
		t.Fatalf("all 应展开全部探针: %v", all)
	}
	if none := parseProbeList("nope"); len(none) != 0 {
		t.Fatalf("未知探针应为空: %v", none)
	}
}

// TestOverheadIntervalDefaultOff #83 验收：开销自观测默认关闭（interval=0），
// 默认路径不构造采样器（不启动采样循环、不调 bpf info 系统调用）。
func TestOverheadIntervalDefaultOff(t *testing.T) {
	if defaultOverheadInterval != 0 {
		t.Fatalf("defaultOverheadInterval = %v, want 0（默认关）", defaultOverheadInterval)
	}
	var buf bytes.Buffer
	em := emit.New(&buf, "", "node-1")
	if s := overhead.New(em, defaultOverheadInterval, []overhead.Target{{Name: "sched_runqlat"}}, nil); s != nil {
		t.Fatal("默认间隔 0 不应构造采样器")
	}
}
