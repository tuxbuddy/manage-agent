package container

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// netCounters 是 /proc/<pid>/net/dev 单接口的四个观测列（rx/tx 的
// bytes 与 drop；与宿主 netflow 指标同口径）。
type netCounters struct {
	RxBytes   uint64
	TxBytes   uint64
	RxDropped uint64
	TxDropped uint64
}

// parseNetDev 解析 /proc/<pid>/net/dev 文本（该文件即容器 netns 的
// 接口计数，接口 → 所属 netns 的映射由此建立）。列口径：
//
//	rx: bytes packets errs drop …（前 8 列）/ tx: 同序（第 9 列起）
//
// 表头行无冒号自然跳过；异常行忽略（不伪造读数）。
func parseNetDev(text string) map[string]netCounters {
	out := map[string]netCounters{}
	for _, line := range strings.Split(text, "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		if name == "" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 12 {
			continue // 列数不足：异常行忽略
		}
		var vals [4]uint64
		ok := true
		for i, col := range []int{0, 3, 8, 11} {
			v, err := strconv.ParseUint(fields[col], 10, 64)
			if err != nil {
				ok = false
				break
			}
			vals[i] = v
		}
		if !ok {
			continue
		}
		out[name] = netCounters{
			RxBytes: vals[0], RxDropped: vals[1],
			TxBytes: vals[2], TxDropped: vals[3],
		}
	}
	return out
}

// maxProcDepth 是 cgroup.procs 缺失时向下找进程的层数上限（systemd
// 驱动下容器目录可能还有子 scope）。
const maxProcDepth = 3

// firstPID 在 cgroup 目录（含子目录，有界）里找一个存活进程的 pid，
// 供读取其 netns 的 /proc/<pid>/net/dev；找不到返回 ok=false（该容器
// 本轮不出网络行，绝不猜 netns）。
func firstPID(dir string) (int, bool) {
	type node struct {
		abs   string
		depth int
	}
	queue := []node{{abs: dir, depth: 0}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, name := range []string{"cgroup.procs", "tasks"} {
			raw, err := os.ReadFile(filepath.Join(n.abs, name))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
					return pid, true
				}
			}
		}
		if n.depth >= maxProcDepth {
			continue
		}
		entries, err := os.ReadDir(n.abs)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() {
				queue = append(queue, node{
					abs:   filepath.Join(n.abs, de.Name()),
					depth: n.depth + 1,
				})
			}
		}
	}
	return 0, false
}

// readNetDev 读取指定 pid 所属 netns 的接口计数（ProcRoot 可注入，
// 单测用 fixture proc 树）。读失败返回 nil（不伪造）。
func readNetDev(procRoot string, pid int) map[string]netCounters {
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "net", "dev"))
	if err != nil {
		return nil
	}
	return parseNetDev(string(raw))
}
