package net

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

const (
	cnetIDA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cnetIDB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	cnetUID  = "632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71"
	cnetUIDU = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
)

func cnetWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func cnetV2Base(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	cnetWrite(t, filepath.Join(base, "cgroup.controllers"), "cpu memory io pids\n")
	return base
}

func cnetScope(base, id string) string {
	return filepath.Join(base, "kubepods.slice",
		"kubepods-burstable-pod"+cnetUIDU+".slice",
		"cri-containerd-"+id+".scope")
}

func cnetCfg() *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.ContainerAttribution.Enabled = true
	cfg.ContainerAttribution.TopK = 16
	cfg.ContainerAttribution.MaxGroups = 512
	cfg.ContainerAttribution.MaxDepth = 8
	return cfg
}

// cnetNetstat 生成 Tcp/TcpExt 两段（含默认白名单全部字段），ActiveOpens/
// RetransSegs 可定制以区分容器 netns。
func cnetNetstat(activeOpens, retrans uint64) string {
	return fmt.Sprintf(
		"Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n"+
			"Tcp: 1 200 120000 -1 %d 4096 128 64 96 1048576 987654 %d 3 1024\n"+
			"TcpExt: SyncookiesReceived ListenOverflows ListenDrops TCPTimeouts TCPLostRetransmit PruneCalled OfoPruned\n"+
			"TcpExt: 0 2 3 45 6 7 8\n", activeOpens, retrans)
}

// cnetSockstat 生成 TCP/UDP/RAW/UNIX 行（含默认白名单全部键），TCP inuse/
// mem 可定制以区分容器 netns。
func cnetSockstat(inuse, mem uint64) string {
	return fmt.Sprintf(
		"TCP: inuse %d orphan 2 tw 12 alloc 40 mem %d\n"+
			"UDP: inuse 5 mem 3\n"+
			"UDPLITE: inuse 1\n"+
			"RAW: inuse 2\n"+
			"UNIX: inuse 7\n", inuse, mem)
}

func cnetSetupContainer(t *testing.T, base, procRoot, id string, pid int, netstat, sockstat string) string {
	t.Helper()
	dir := cnetScope(base, id)
	cnetWrite(t, filepath.Join(dir, "cgroup.procs"), fmt.Sprintf("%d\n", pid))
	cnetWrite(t, filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net", "netstat"), netstat)
	cnetWrite(t, filepath.Join(procRoot, fmt.Sprintf("%d", pid), "net", "sockstat"), sockstat)
	return dir
}

func cnetContainerRows(ms []*agent.Metric, prefix string) []*agent.Metric {
	var out []*agent.Metric
	for _, m := range ms {
		if len(m.Name) >= len(prefix) && m.Name[:len(prefix)] == prefix {
			out = append(out, m)
		}
	}
	return out
}

func cnetByContainer(ms []*agent.Metric) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, m := range ms {
		id := m.Tags["container_id"]
		if id == "" {
			continue
		}
		if out[id] == nil {
			out[id] = map[string]float64{}
		}
		out[id][m.Name] = *m.NumValue
	}
	return out
}

// TestNetstatContainer_NetnsIsolation：两容器各自 netns 的 netstat 数据
// 归属到各自容器（不同 pid/netns 不串线），宿主行无标签不变。
func TestNetstatContainer_NetnsIsolation(t *testing.T) {
	base := cnetV2Base(t)
	procRoot := t.TempDir()
	cnetSetupContainer(t, base, procRoot, cnetIDA, 1001,
		cnetNetstat(5120, 512), cnetSockstat(3, 10))
	cnetSetupContainer(t, base, procRoot, cnetIDB, 2002,
		cnetNetstat(7777, 88), cnetSockstat(9, 20))
	hostPath := filepath.Join(t.TempDir(), "netstat")
	cnetWrite(t, hostPath, cnetNetstat(11, 22))

	task := NewNetstatTask(cnetCfg())
	task.ProcPath = hostPath
	task.ContainerBase = base
	task.ProcRoot = procRoot
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	cont := cnetContainerRows(got, "kernel_monitor.container.netstat.")
	if len(cont) != 2*len(DefaultNetstatFields) {
		t.Fatalf("container netstat rows = %d, want %d", len(cont), 2*len(DefaultNetstatFields))
	}
	by := cnetByContainer(cont)
	if by[cnetIDA]["kernel_monitor.container.netstat.tcp.active_opens"] != 5120 ||
		by[cnetIDA]["kernel_monitor.container.netstat.tcp.retrans_segs"] != 512 {
		t.Errorf("container A netstat wrong: %v", by[cnetIDA])
	}
	if by[cnetIDB]["kernel_monitor.container.netstat.tcp.active_opens"] != 7777 ||
		by[cnetIDB]["kernel_monitor.container.netstat.tcp.retrans_segs"] != 88 {
		t.Errorf("container B netstat wrong: %v", by[cnetIDB])
	}
	for _, m := range cont {
		if m.Tags["pod_uid"] != cnetUID || m.Tags["container_qos"] != "burstable" ||
			m.Tags["container_runtime"] != "containerd" {
			t.Errorf("container tags wrong: %v", m.Tags)
		}
	}
	host := cnetContainerRows(got, "kernel_monitor.netstat.")
	if len(host) != len(DefaultNetstatFields) {
		t.Fatalf("host netstat rows = %d, want %d", len(host), len(DefaultNetstatFields))
	}
	for _, m := range host {
		if len(m.Tags) != 0 {
			t.Errorf("host netstat row must stay untagged: %+v", m)
		}
	}
}

// TestSockstatContainer_NetnsIsolation：两容器 netns sockstat 隔离正确；
// 容器退出后容器行停止产出；发现失败宿主行照常。
func TestSockstatContainer_NetnsIsolation(t *testing.T) {
	base := cnetV2Base(t)
	procRoot := t.TempDir()
	dirA := cnetSetupContainer(t, base, procRoot, cnetIDA, 1001,
		cnetNetstat(1, 1), cnetSockstat(3, 10))
	cnetSetupContainer(t, base, procRoot, cnetIDB, 2002,
		cnetNetstat(2, 2), cnetSockstat(9, 20))
	hostPath := filepath.Join(t.TempDir(), "sockstat")
	cnetWrite(t, hostPath, cnetSockstat(34, 58))

	task := NewSockstatTask(cnetCfg())
	task.ProcPath = hostPath
	task.ContainerBase = base
	task.ProcRoot = procRoot
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	cont := cnetContainerRows(got, "kernel_monitor.container.sockstat.")
	if len(cont) != 2*len(DefaultSockstatFields) {
		t.Fatalf("container sockstat rows = %d, want %d", len(cont), 2*len(DefaultSockstatFields))
	}
	by := cnetByContainer(cont)
	if by[cnetIDA]["kernel_monitor.container.sockstat.tcp.inuse"] != 3 ||
		by[cnetIDA]["kernel_monitor.container.sockstat.tcp.mem"] != 10 {
		t.Errorf("container A sockstat wrong: %v", by[cnetIDA])
	}
	if by[cnetIDB]["kernel_monitor.container.sockstat.tcp.inuse"] != 9 ||
		by[cnetIDB]["kernel_monitor.container.sockstat.tcp.mem"] != 20 {
		t.Errorf("container B sockstat wrong: %v", by[cnetIDB])
	}
	host := cnetContainerRows(got, "kernel_monitor.sockstat.")
	if len(host) != len(DefaultSockstatFields) {
		t.Fatalf("host sockstat rows = %d, want %d", len(host), len(DefaultSockstatFields))
	}
	for _, m := range host {
		if len(m.Tags) != 0 {
			t.Errorf("host sockstat row must stay untagged: %+v", m)
		}
	}
	if host[0].Name == "" {
		t.Fatal("host rows empty")
	}

	// 容器退出（cgroup 目录消失）：容器行停止产出。
	if err := os.RemoveAll(dirA); err != nil {
		t.Fatal(err)
	}
	got2, err := task.DoCollect(time.Unix(1700000010, 0))
	if err != nil {
		t.Fatalf("DoCollect after exit: %v", err)
	}
	cont2 := cnetContainerRows(got2, "kernel_monitor.container.sockstat.")
	if len(cont2) != len(DefaultSockstatFields) {
		t.Fatalf("after exit container rows = %d, want %d", len(cont2), len(DefaultSockstatFields))
	}
	for _, m := range cont2 {
		if m.Tags["container_id"] != cnetIDB {
			t.Errorf("exited container still emitted: %v", m.Tags)
		}
	}

	// 容器发现失败：宿主行照常、无错误。
	taskMissing := NewSockstatTask(cnetCfg())
	taskMissing.ProcPath = hostPath
	taskMissing.ContainerBase = filepath.Join(t.TempDir(), "missing")
	taskMissing.ProcRoot = procRoot
	got3, err := taskMissing.DoCollect(time.Unix(1700000020, 0))
	if err != nil {
		t.Fatalf("discovery failure must not error: %v", err)
	}
	if len(cnetContainerRows(got3, "kernel_monitor.container.")) != 0 {
		t.Fatalf("no container rows expected on discovery failure")
	}
	if len(cnetContainerRows(got3, "kernel_monitor.sockstat.")) != len(DefaultSockstatFields) {
		t.Fatalf("host rows must remain on discovery failure")
	}
}

// TestNetstatSockstatContainer_Disabled：开关默认 false → 有容器夹具也
// 不产容器行、宿主行无标签（零增量）。
func TestNetstatSockstatContainer_Disabled(t *testing.T) {
	base := cnetV2Base(t)
	procRoot := t.TempDir()
	cnetSetupContainer(t, base, procRoot, cnetIDA, 1001,
		cnetNetstat(5120, 512), cnetSockstat(3, 10))
	hostDir := t.TempDir()
	hostNetstat := filepath.Join(hostDir, "netstat")
	hostSockstat := filepath.Join(hostDir, "sockstat")
	cnetWrite(t, hostNetstat, cnetNetstat(11, 22))
	cnetWrite(t, hostSockstat, cnetSockstat(34, 58))
	cfg := &config.AppConfig{} // 默认关

	nsTask := NewNetstatTask(cfg)
	nsTask.ProcPath = hostNetstat
	nsTask.ContainerBase = base
	nsTask.ProcRoot = procRoot
	nsGot, err := nsTask.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("netstat DoCollect: %v", err)
	}
	if len(cnetContainerRows(nsGot, "kernel_monitor.container.")) != 0 {
		t.Fatal("disabled netstat must emit no container rows")
	}
	if len(cnetContainerRows(nsGot, "kernel_monitor.netstat.")) != len(DefaultNetstatFields) {
		t.Fatal("disabled netstat host rows changed")
	}

	ssTask := NewSockstatTask(cfg)
	ssTask.ProcPath = hostSockstat
	ssTask.ContainerBase = base
	ssTask.ProcRoot = procRoot
	ssGot, err := ssTask.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("sockstat DoCollect: %v", err)
	}
	if len(cnetContainerRows(ssGot, "kernel_monitor.container.")) != 0 {
		t.Fatal("disabled sockstat must emit no container rows")
	}
	if len(cnetContainerRows(ssGot, "kernel_monitor.sockstat.")) != len(DefaultSockstatFields) {
		t.Fatal("disabled sockstat host rows changed")
	}
}

// TestTcpMemoryContainer_PerNetns：容器 tcp_memory 水位按各 netns sockstat
// 的 TCP mem 产出，限额沿用宿主 tcp_mem 高水位；关闭开关无容器行。
func TestTcpMemoryContainer_PerNetns(t *testing.T) {
	base := cnetV2Base(t)
	procRoot := t.TempDir()
	cnetSetupContainer(t, base, procRoot, cnetIDA, 1001,
		cnetNetstat(1, 1), cnetSockstat(3, 10))
	cnetSetupContainer(t, base, procRoot, cnetIDB, 2002,
		cnetNetstat(2, 2), cnetSockstat(9, 20))
	hostDir := t.TempDir()
	hostSockstat := filepath.Join(hostDir, "sockstat")
	hostTcpMem := filepath.Join(hostDir, "tcp_mem")
	cnetWrite(t, hostSockstat, cnetSockstat(34, 58))
	cnetWrite(t, hostTcpMem, "100 200 300\n")

	task := NewTcpMemoryTask(cnetCfg())
	task.SockstatPath = hostSockstat
	task.TcpMemPath = hostTcpMem
	task.ContainerBase = base
	task.ProcRoot = procRoot
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	cont := cnetContainerRows(got, "kernel_monitor.container.tcp_memory.")
	if len(cont) != 2*4 {
		t.Fatalf("container tcp_memory rows = %d, want 8", len(cont))
	}
	by := cnetByContainer(cont)
	if by[cnetIDA]["kernel_monitor.container.tcp_memory.usage_pages"] != 10 ||
		by[cnetIDA]["kernel_monitor.container.tcp_memory.limit_pages"] != 300 {
		t.Errorf("container A tcp_memory wrong: %v", by[cnetIDA])
	}
	if by[cnetIDB]["kernel_monitor.container.tcp_memory.usage_pages"] != 20 {
		t.Errorf("container B tcp_memory wrong: %v", by[cnetIDB])
	}
	wantBytes := 10 * float64(os.Getpagesize())
	if by[cnetIDA]["kernel_monitor.container.tcp_memory.usage_bytes"] != wantBytes {
		t.Errorf("usage_bytes = %v, want %v",
			by[cnetIDA]["kernel_monitor.container.tcp_memory.usage_bytes"], wantBytes)
	}
	if pct := by[cnetIDA]["kernel_monitor.container.tcp_memory.usage_percent"]; pct < 3.33 || pct > 3.34 {
		t.Errorf("usage_percent = %v, want ≈3.33", pct)
	}
	// 宿主行：4 条无标签。
	host := cnetContainerRows(got, "kernel_monitor.tcp_memory.")
	if len(host) != 4 {
		t.Fatalf("host tcp_memory rows = %d, want 4", len(host))
	}

	// 关闭开关。
	offTask := NewTcpMemoryTask(&config.AppConfig{})
	offTask.SockstatPath = hostSockstat
	offTask.TcpMemPath = hostTcpMem
	offTask.ContainerBase = base
	offTask.ProcRoot = procRoot
	off, err := offTask.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("off DoCollect: %v", err)
	}
	if len(cnetContainerRows(off, "kernel_monitor.container.")) != 0 {
		t.Fatal("disabled tcp_memory must emit no container rows")
	}
	if len(cnetContainerRows(off, "kernel_monitor.tcp_memory.")) != 4 {
		t.Fatal("disabled tcp_memory host rows changed")
	}
}
