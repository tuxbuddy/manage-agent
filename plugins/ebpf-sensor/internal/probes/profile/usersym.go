package profile

// usersym —— 用户态帧 ELF 符号化（manage-agent#16「栈符号化」的用户态部分）。
//
// 背景：perf 采样拿到的是进程虚拟地址，此前 folded-text 里用户态帧只能输出
// 原始十六进制（不伪造符号）。本文件在探针启动时（-profile-pid 指定目标进程）
// 一次性构建该进程的用户态符号表：
//
//  1. 读 /proc/<pid>/maps，取所有「可执行 + 有文件路径」的映射
//     （r-xp … /usr/bin/foo）；匿名映射 / [vdso] / [heap] 直接跳过；
//  2. 对每个唯一路径用 debug/elf 解析 .symtab / .dynsym 的函数符号
//     （STT_FUNC / STT_GNU_IFUNC），把符号 vaddr 经 PT_LOAD 段换算成文件偏移；
//  3. 解析时 pc → 文件偏移：foff = pc - map.start + map.offset，再在该文件的
//     符号表里二分定位 —— 这样 PIE/ASLR 下的相对地址天然正确。
//
// 诚实边界（与 internal/ksym 同一套原则）：
//   - 任何一步读不到（无权限看 /proc/<pid>/maps、二进制被 strip 掉 symtab、
//     文件已被删除、非 ELF）→ 返回错误，探针回退为十六进制原始地址，
//     并在 profile.artifact 的 symbolization 字段如实标注，绝不伪造符号名；
//   - 符号 size 未知（size==0）时只在「到下一个符号的距离」内归因，
//     没有下一个符号就不归因（宁可输出十六进制，也不猜）；
//   - 本表只覆盖 -profile-pid 指定的单进程；全机采样（-profile-pid=-1）
//     涉及任意进程，不做用户态符号化（仍走十六进制）。

import (
	"debug/elf"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// IO 钩子：测试注入 fixture；生产读 /proc/<pid>/maps 与真实 ELF。
// 不设 build tag —— 解析逻辑本身可移植，非 Linux 上由调用方（读不到 maps）自然降级。
var (
	readProcMaps = func(pid int) ([]byte, error) {
		return os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	}
	openELF = elf.Open
)

// userMapping 是一条可执行文件映射（/proc/<pid/maps> 行的解析结果）。
type userMapping struct {
	start uint64 // 映射起始（含）
	end   uint64 // 映射结束（不含）
	off   uint64 // 映射起点对应的文件偏移
	path  string // 映射文件路径（已剥离 " (deleted)" 后缀）
}

// userSymbol 是按文件偏移索引的函数符号。
type userSymbol struct {
	fileOff uint64 // 符号起始的文件偏移（由 ELF vaddr 经 PT_LOAD 换算）
	size    uint64 // 符号字节长度；0 表示未知
	name    string
}

// userSymTable 是解析完成的用户态符号表（maps 按 start 升序，符号按 fileOff 升序）。
type userSymTable struct {
	maps  []userMapping
	files map[string][]userSymbol
}

// parseProcMaps 解析 /proc/<pid>/maps 文本，只保留可执行且带文件路径的映射。
// 容忍残行/坏行（逐行独立，一行解析失败不影响其余）。
func parseProcMaps(data []byte) []userMapping {
	var out []userMapping
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 形如：7f2a00000000-7f2a00021000 r-xp 00021000 08:02 131086 /usr/lib/libc.so.6
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		hy := strings.IndexByte(fields[0], '-')
		if hy <= 0 {
			continue
		}
		start, err1 := strconv.ParseUint(fields[0][:hy], 16, 64)
		end, err2 := strconv.ParseUint(fields[0][hy+1:], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		perms := fields[1]
		if len(perms) < 3 || perms[2] != 'x' {
			continue // 只有可执行段才可能承载 PC
		}
		off, err := strconv.ParseUint(fields[2], 16, 64)
		if err != nil {
			continue
		}
		var path string
		if len(fields) >= 6 {
			// 路径可能含空格：fields[5:] 重新拼接；剥离内核的 " (deleted)" 标记。
			path = strings.TrimSuffix(strings.Join(fields[5:], " "), " (deleted)")
		}
		if path == "" || strings.HasPrefix(path, "[") {
			continue // 匿名映射 / [vdso] / [heap] 等无文件符号可查
		}
		out = append(out, userMapping{start: start, end: end, off: off, path: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

type loadSegment struct {
	vaddr uint64
	memsz uint64
	off   uint64
}

// elfLoadSegments 取出全部 PT_LOAD 段（vaddr → 文件偏移换算用）。
func elfLoadSegments(f *elf.File) []loadSegment {
	var out []loadSegment
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			out = append(out, loadSegment{vaddr: p.Vaddr, memsz: p.Memsz, off: p.Off})
		}
	}
	return out
}

// vaddrToFileOffset 把 ELF 链接期 vaddr 换算成文件偏移（PIE 的 vaddr 通常从 0 起）。
func vaddrToFileOffset(loads []loadSegment, v uint64) (uint64, bool) {
	for _, l := range loads {
		if l.memsz > 0 && v >= l.vaddr && v < l.vaddr+l.memsz {
			return l.off + (v - l.vaddr), true
		}
	}
	return 0, false
}

// elfSymbols 解析单个 ELF 的 .symtab 与 .dynsym，提取函数符号并换算为文件偏移。
// 没有 PT_LOAD 或一个函数符号都没有都视为「不可符号化」（返回错误，调用方回退）。
func elfSymbols(path string) ([]userSymbol, error) {
	f, err := openELF(path)
	if err != nil {
		return nil, fmt.Errorf("usersym: open %s: %w", path, err)
	}
	defer f.Close()

	loads := elfLoadSegments(f)
	if len(loads) == 0 {
		return nil, fmt.Errorf("usersym: %s: no PT_LOAD segment", path)
	}

	var out []userSymbol
	add := func(syms []elf.Symbol) {
		for _, s := range syms {
			if s.Name == "" || s.Value == 0 || s.Section == elf.SHN_UNDEF {
				continue
			}
			switch elf.ST_TYPE(s.Info) {
			case elf.STT_FUNC, elf.STT_GNU_IFUNC:
			default:
				continue // 只归因函数，不把数据符号当栈帧
			}
			foff, ok := vaddrToFileOffset(loads, s.Value)
			if !ok {
				continue
			}
			out = append(out, userSymbol{fileOff: foff, size: s.Size, name: s.Name})
		}
	}
	// .symtab（未 strip）与 .dynsym（strip 后仍保留导出函数）都收。
	if syms, err := f.Symbols(); err == nil {
		add(syms)
	}
	if syms, err := f.DynamicSymbols(); err == nil {
		add(syms)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("usersym: %s: no function symbols (stripped?)", path)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].fileOff != out[j].fileOff {
			return out[i].fileOff < out[j].fileOff
		}
		return out[i].name < out[j].name
	})
	return out, nil
}

// loadUserSymTable 为 pid 构建用户态符号表（探针启动时调用一次）。
// 任何一步失败都返回错误：调用方保留 nil 表，foldChain 逐帧回退十六进制。
func loadUserSymTable(pid int) (*userSymTable, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("usersym: invalid pid %d", pid)
	}
	raw, err := readProcMaps(pid)
	if err != nil {
		return nil, fmt.Errorf("usersym: read /proc/%d/maps: %w", pid, err)
	}
	maps := parseProcMaps(raw)
	if len(maps) == 0 {
		return nil, fmt.Errorf("usersym: pid %d has no executable file mapping", pid)
	}

	files := make(map[string][]userSymbol, len(maps))
	var lastErr error
	for _, m := range maps {
		if _, seen := files[m.path]; seen {
			continue
		}
		syms, err := elfSymbols(m.path)
		if err != nil {
			lastErr = err // 单个文件不可读不算整体失败（其余文件仍可用）
			continue
		}
		files[m.path] = syms
	}
	if len(files) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("usersym: pid %d: no symbolizable mapping", pid)
		}
		return nil, lastErr
	}
	return &userSymTable{maps: maps, files: files}, nil
}

// Resolve 把用户态 PC 解析为 "func" 或 "func+0xOFF"。
// 不在任何已知映射内、或落不到任何函数符号里时返回 ok=false（调用方回退十六进制）。
// nil 表（未启用/加载失败）同样返回 false。
func (t *userSymTable) Resolve(pc uint64) (string, bool) {
	if t == nil || pc == 0 || len(t.maps) == 0 {
		return "", false
	}
	// 二分找包含 pc 的映射（maps 按 start 升序，取第一个 end > pc 的）。
	i := sort.Search(len(t.maps), func(i int) bool { return t.maps[i].end > pc })
	if i >= len(t.maps) || pc < t.maps[i].start {
		return "", false
	}
	m := t.maps[i]
	foff := pc - m.start + m.off

	syms := t.files[m.path]
	if len(syms) == 0 {
		return "", false
	}
	j := sort.Search(len(syms), func(j int) bool { return syms[j].fileOff > foff })
	if j == 0 {
		return "", false // pc 落在首个函数符号之前（ELF 头/对齐填充）
	}
	s := syms[j-1]
	delta := foff - s.fileOff
	switch {
	case s.size > 0:
		if delta >= s.size {
			return "", false // 已越过该函数末尾
		}
	default:
		// size 未知：只在「到下一个符号的距离」内归因；没有下一个符号就不猜。
		if j >= len(syms) {
			return "", false
		}
		gap := syms[j].fileOff - s.fileOff
		if gap == 0 || delta >= gap {
			return "", false
		}
	}
	if delta == 0 {
		return s.name, true
	}
	return fmt.Sprintf("%s+0x%x", s.name, delta), true
}

// symbolizationLabel 是 profile.artifact 里 symbolization 字段的如实标注。
func (t *userSymTable) symbolizationLabel() string {
	if t == nil {
		return "kernel=kallsyms, user=raw-address"
	}
	return "kernel=kallsyms, user=elf-symtab"
}
