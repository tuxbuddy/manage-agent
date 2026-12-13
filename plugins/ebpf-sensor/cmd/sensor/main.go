// Command ebpf_sensor 是受管节点上的内核观测插件入口。
//
// 当前实现（#9）：提供内核 eBPF 能力探测（-doctor）与探针调度决策输出；
// 具体 BPF 探针（#10–#13）与常驻 Daemon 生命周期（#7）将在此基础上接入。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
)

func main() {
	doctor := flag.Bool("doctor", true, "探测内核 eBPF 能力并输出结构化 JSON 报告（含各探针启用/降级决策）")
	timeout := flag.Duration("timeout", 10*time.Second, "单次能力探测的超时时间")
	flag.Parse()

	if !*doctor {
		fmt.Fprintln(os.Stderr, "no probe mode selected; use -doctor to inspect kernel capabilities")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	det := features.NewDetector()
	rep := det.Detect(ctx)
	decisions := features.Plan(features.DefaultRequirements(), rep)

	out := struct {
		Plugin    string                   `json:"plugin"`
		Version   string                   `json:"version"`
		Supported bool                     `json:"supported"`
		Report    features.Report          `json:"report"`
		Probes    []features.ProbeDecision `json:"probes"`
	}{
		Plugin:    "ebpf_sensor",
		Version:   "v0.1.0",
		Supported: rep.Supports(features.CheckBPFSyscall),
		Report:    rep,
		Probes:    decisions,
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode doctor report: %v\n", err)
		os.Exit(1)
	}
	// 注意：内核不支持 eBPF 属于预期环境状态（supported=false），不以非零码退出，
	// 避免宿主插件监控将「内核不兼容」误判为插件崩溃并反复重启。
}
