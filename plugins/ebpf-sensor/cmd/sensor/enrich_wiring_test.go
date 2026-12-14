package main

import (
	"os"
	"strings"
	"testing"
)

// containerEnrichedProbes 是 #61 要求接入 CRI 富化的探针分支
// （reclaim/vfs/irq 早已接入；sched/blockio/fs/tcp/oom/offcpu 是本单补齐的；
// anomaly 为 #73 新探针，容器归属是其验收项，同样入列）。
var containerEnrichedProbes = []string{
	"sched", "blockio", "fs", "tcp", "oom",
	"reclaim", "vfs", "irq", "offcpu", "anomaly",
}

// TestProbeBranchesWireContainerEnricher #61 回归门禁：runProbes 的每个
// 富化探针分支都必须调用 SetContainerEnricher。
//
// 为什么用源码扫描而不是行为断言：注入发生在探针构造处，探针内部的 cri
// 字段从包外不可观测；而本单的原始 bug 恰恰就是「offcpu 定义了
// SetContainerEnricher 却从未在 main.go 注入」—— wiring遗漏只有在源码层
// 才能被确定性钉住（行为测试要真内核 + 真 CRI socket 才跑得到）。
func TestProbeBranchesWireContainerEnricher(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("读取 main.go: %v", err)
	}
	// 逐个 case 分支切开（runProbes 的 switch 写作 `case "<name>":`）。
	segments := strings.Split(string(src), "case \"")
	seen := map[string]string{}
	for _, seg := range segments[1:] {
		end := strings.Index(seg, "\"")
		if end < 0 {
			continue
		}
		name := seg[:end]
		// 只关注探针分支；其余 switch（如 runProbes 之外的）不含探针名。
		body := seg
		if next := strings.Index(body, "\n\t\tcase \""); next >= 0 {
			body = body[:next]
		}
		seen[name] = body
	}

	for _, name := range containerEnrichedProbes {
		body, ok := seen[name]
		if !ok {
			t.Errorf("runProbes 缺少 %q 分支", name)
			continue
		}
		if !strings.Contains(body, "SetContainerEnricher") {
			t.Errorf("探针分支 %q 未注入容器富化器（#61）:\n%s", name, body)
		}
	}
	// 反向校验：扫描确实命中了全部目标分支（防止切分方式失效后空转）。
	if len(seen) == 0 {
		t.Fatal("未扫描到任何 case 分支——切分方式失效，测试本身是错的")
	}
}
