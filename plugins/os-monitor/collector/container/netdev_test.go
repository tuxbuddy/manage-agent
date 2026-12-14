package container

import (
	"path/filepath"
	"strconv"
	"testing"
)

// netDevText 拼 /proc/<pid>/net/dev 内容：iface→(rxBytes, rxDrop, txBytes,
// txDrop)；其余列填 0（列序与内核一致）。
func netDevText(ifaces map[string][4]uint64) string {
	out := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
`
	// 固定顺序（map 遍历顺序不定，测试断言按名查表，不依赖行序）。
	for _, name := range []string{"eth0", "eth1", "lo"} {
		v, ok := ifaces[name]
		if !ok {
			continue
		}
		out += " " + name + ": " +
			// rx 8 列：bytes packets errs drop …
			strconv.FormatUint(v[0], 10) + " 1 1 " + strconv.FormatUint(v[1], 10) +
			" 0 0 0 0 " +
			// tx 8 列：bytes packets errs drop …
			strconv.FormatUint(v[2], 10) + " 1 1 " + strconv.FormatUint(v[3], 10) +
			" 0 0 0 0\n"
	}
	return out
}

// TestParseNetDev：rx/tx 的 bytes 与 drop 列位正确（rx[0]/rx[3]、
// tx[8]/tx[11]），表头行与异常行不产数据。
func TestParseNetDev(t *testing.T) {
	got := parseNetDev(netDevText(map[string][4]uint64{
		"eth0": {1000, 2, 500, 1},
		"lo":   {9, 0, 9, 0},
	}))
	if len(got) != 2 {
		t.Fatalf("接口数 = %d, want 2: %+v", len(got), got)
	}
	if got["eth0"].RxBytes != 1000 || got["eth0"].RxDropped != 2 ||
		got["eth0"].TxBytes != 500 || got["eth0"].TxDropped != 1 {
		t.Fatalf("eth0 计数 = %+v", got["eth0"])
	}
	if got["lo"].RxBytes != 9 || got["lo"].TxBytes != 9 {
		t.Fatalf("lo 计数 = %+v", got["lo"])
	}

	// 异常行（列数不足）忽略。
	if m := parseNetDev("bad: 1 2\n"); len(m) != 0 {
		t.Fatalf("异常行不应产数据: %+v", m)
	}
}

// TestFirstPID：直读 cgroup.procs / 向下有界查找 / 找不到三种路径。
func TestFirstPID(t *testing.T) {
	top := t.TempDir()
	writeFile(t, filepath.Join(top, "cgroup.procs"), "1234\n5678\n")
	if pid, ok := firstPID(top); !ok || pid != 1234 {
		t.Fatalf("直读 procs = %d, %v", pid, ok)
	}

	// 顶层空、子目录才有进程（systemd 子 scope 形态）。
	nested := t.TempDir()
	writeFile(t, filepath.Join(nested, "cgroup.procs"), "")
	writeFile(t, filepath.Join(nested, "child", "cgroup.procs"), "42\n")
	if pid, ok := firstPID(nested); !ok || pid != 42 {
		t.Fatalf("子目录 procs = %d, %v", pid, ok)
	}

	// 深度超限 / 无进程 → 找不到。
	deep := t.TempDir()
	writeFile(t, filepath.Join(deep, "a", "b", "c", "d", "cgroup.procs"), "7\n")
	if _, ok := firstPID(deep); ok {
		t.Fatal("超过 maxProcDepth 不应找到进程")
	}
	empty := t.TempDir()
	writeFile(t, filepath.Join(empty, "cgroup.procs"), "\n")
	if _, ok := firstPID(empty); ok {
		t.Fatal("空 procs 不应返回 pid")
	}
}

// TestReadNetDev：按 ProcRoot 注入 fixture proc 树；缺失返回 nil。
func TestReadNetDev(t *testing.T) {
	proc := t.TempDir()
	writeFile(t, filepath.Join(proc, "1234", "net", "dev"),
		netDevText(map[string][4]uint64{"eth0": {7, 0, 3, 0}}))
	got := readNetDev(proc, 1234)
	if got == nil || got["eth0"].RxBytes != 7 || got["eth0"].TxBytes != 3 {
		t.Fatalf("net/dev = %+v", got)
	}
	if readNetDev(proc, 9999) != nil {
		t.Fatal("缺失 pid 应返回 nil")
	}
}
