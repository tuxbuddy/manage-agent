package irq

// migrate_layout.go —— sched_migrate_task 字段布局的运行时解析（#63 实证修复）。
//
// 为什么不能硬编码：该 tracepoint 的字段序**随内核变化**。7.0 实测 format 为
//
//	field:__data_loc char[] comm;	offset:8;	size:4;	signed:0;
//	field:pid_t pid;	offset:12;	size:4;	signed:1;
//	field:int prio;	offset:16;	size:4;	signed:1;
//	field:int orig_cpu;	offset:20;	size:4;	signed:1;
//	field:int dest_cpu;	offset:24;	size:4;	signed:1;
//
// 而旧实现按 `char comm[16]@8, pid@24` 读 → pid 实际读到 dest_cpu：Top-K 全是
// 0..N 的 CPU 号、comm 是乱码（#63 harness 实测）。布局差异只有两条信息：
// 固定字段区上界、comm/pid 的偏移与 comm 是否 __data_loc——启动时从 tracefs
// format 解析一次写进 BPF 的 mig_cfg map，程序按运行时偏移读取；解析不出就
// valid=0 → 只计迁移总数、不做 pid/comm 归属（绝不猜）。这与 #46/#48 的
// 「按 tracefs format 核对偏移」纪律同源，只是把核对结果交给 BPF 用。

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readTracefsFile 读取 tracefs 下的相对路径文件（按标准挂载点顺序尝试），
// 不可读返回空串。可注入供单测。
var readTracefsFile = func(rel string) string {
	for _, base := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(filepath.Join(base, rel))
		if err == nil {
			return string(b)
		}
	}
	return ""
}

// migrateFormatRel 是 sched_migrate_task 的 format 文件相对 tracefs 的路径。
const migrateFormatRel = "events/sched/sched_migrate_task/format"

// parseMigrateFormat 从 format 文本解析 mig_cfg 所需的布局。
// 缺 comm/pid、固定区越界（BPF 侧只支持 16..48 字节）或偏移不自洽 → ok=false。
func parseMigrateFormat(content string) (irqMigLayout, bool) {
	if strings.TrimSpace(content) == "" {
		return irqMigLayout{}, false
	}
	commOff, pidOff := -1, -1
	commDLoc := false
	fixed := 0
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "field:") {
			continue
		}
		off := fieldAttr(line, "offset:")
		size := fieldAttr(line, "size:")
		if off < 0 || size < 0 {
			continue
		}
		if off+size > fixed {
			fixed = off + size
		}
		name, typ := parseFieldDecl(line)
		switch name {
		case "comm":
			commOff = off
			commDLoc = strings.Contains(typ, "__data_loc")
		case "pid":
			pidOff = off
		}
	}

	// 与 BPF 侧的边界检查一一对应（改一边必须同步另一边）。
	if commOff < 0 || pidOff < 0 {
		return irqMigLayout{}, false
	}
	if fixed < 16 || fixed > 48 {
		return irqMigLayout{}, false
	}
	if pidOff > 44 || fixed < pidOff+4 {
		return irqMigLayout{}, false
	}
	if commDLoc {
		if commOff > 44 || fixed < commOff+4 {
			return irqMigLayout{}, false
		}
	} else if commOff > 32 || fixed < commOff+16 {
		return irqMigLayout{}, false
	}

	dloc := uint32(0)
	if commDLoc {
		dloc = 1
	}
	return irqMigLayout{
		Valid:    1,
		Fixed:    uint32(fixed),
		CommOff:  uint32(commOff),
		CommDloc: dloc,
		PidOff:   uint32(pidOff),
	}, true
}

// fieldAttr 取 `key:N;` 形态属性的数值（找不到/非数字返回 -1）。
func fieldAttr(line, key string) int {
	i := strings.Index(line, key)
	if i < 0 {
		return -1
	}
	rest := line[i+len(key):]
	j := strings.IndexByte(rest, ';')
	if j < 0 {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(rest[:j]))
	if err != nil {
		return -1
	}
	return n
}

// parseFieldDecl 拆 `field:<type> <name>;` → (name, typ)。
// name 去掉数组下标（char comm[16] → comm）。
func parseFieldDecl(line string) (name, typ string) {
	rest := line[len("field:"):]
	if i := strings.IndexByte(rest, ';'); i >= 0 {
		rest = rest[:i]
	}
	rest = strings.TrimSpace(rest)
	sp := strings.LastIndexByte(rest, ' ')
	if sp < 0 {
		return "", rest
	}
	typ, name = rest[:sp], rest[sp+1:]
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	return name, typ
}
