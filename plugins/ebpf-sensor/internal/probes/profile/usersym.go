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
// GNU Build ID（manage-agent#62）：每个映射文件另解析 .note.gnu.build-id
// （节头被剥离时回退扫 PT_NOTE 段），得到 path → build_id 索引并随
// profile.artifact / profile.pprof 上报——strip 后的二进制（无 symtab 但有
// Build ID）据此与外部符号源（debuginfod / 本地 debuginfo 按 build-id 键）
// 关联；Build ID 缺失时 build_id_quality 显式标 unsupported + 原因，
// 不静默降级。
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
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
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
	// buildIDs 是 path → GNU Build ID（#62）。与符号表**独立**收集：strip 后
	// 的文件没有符号也照样留下 Build ID，供外部符号源（按 build-id 键）关联。
	buildIDs map[string]string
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

// ---- GNU Build ID（#62） ----

// ntGNUBuildID 是 GNU Build ID note 类型（include/uapi/linux/elfnote.h）。
const ntGNUBuildID = 3

// noteAlign 是 ELF note 头之后 name/desc 各自的 4 字节对齐步长。
const noteAlign = 4

// parseBuildIDNotes 从一段 note 数据（.note.gnu.build-id 节或 PT_NOTE 段）
// 里取出 GNU Build ID 的十六进制串。形状（逐条）：
//
//	namesz(4) descsz(4) type(4) name[pad4] desc[pad4]
//
// 找不到 GNU build-id 返回 ok=false——调用方如实标注 unsupported，绝不编造。
func parseBuildIDNotes(bo binary.ByteOrder, data []byte) (string, bool) {
	align := func(n int) int { return (n + noteAlign - 1) &^ (noteAlign - 1) }
	off := 0
	for off+12 <= len(data) {
		namesz := int(bo.Uint32(data[off:]))
		descsz := int(bo.Uint32(data[off+4:]))
		typ := bo.Uint32(data[off+8:])
		off += 12
		// 溢出/越界防御：损坏的 note 直接判定解析失败（不越界读）。
		if namesz < 0 || namesz > len(data)-off {
			return "", false
		}
		name := data[off : off+namesz]
		off = align(off + namesz)
		if descsz < 0 || off > len(data) || descsz > len(data)-off {
			return "", false
		}
		desc := data[off : off+descsz]
		off = align(off + descsz)
		if typ == ntGNUBuildID && namesz >= 4 && string(name[:4]) == "GNU\x00" && descsz > 0 {
			return hex.EncodeToString(desc), true
		}
	}
	return "", false
}

// elfBuildID 解析已打开 ELF 的 GNU Build ID：优先 .note.gnu.build-id 节，
// 节头被剥离（部分 strip 形态）时回退扫 PT_NOTE 段。两者都没有 → false。
func elfBuildID(f *elf.File) (string, bool) {
	if s := f.Section(".note.gnu.build-id"); s != nil {
		if data, err := s.Data(); err == nil {
			if id, ok := parseBuildIDNotes(f.ByteOrder, data); ok {
				return id, true
			}
		}
	}
	const maxNoteSize = 1 << 20 // note 段本该几百字节；异常大直接跳过防 OOM
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 || p.Filesz > maxNoteSize {
			continue
		}
		buf := make([]byte, p.Filesz)
		if _, err := p.ReadAt(buf, 0); err != nil {
			continue
		}
		if id, ok := parseBuildIDNotes(f.ByteOrder, buf); ok {
			return id, true
		}
	}
	return "", false
}

// elfBuildIDPath 打开 path 并解析 Build ID（打开失败返回 err）。
// 找到但没有 GNU build-id 段时 ok=false、err=nil（缺 Build ID 不是 IO 错误）。
func elfBuildIDPath(path string) (string, bool, error) {
	f, err := openELF(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	id, ok := elfBuildID(f)
	return id, ok, nil
}

// loadUserSymTable 为 pid 构建用户态符号表（探针启动时调用一次）。
// 有可符号化文件**或**有 Build ID 即算成功：strip 后的二进制没有符号表，
// 但 Build ID 仍要留下（#62 关联符号源）；两者皆无才回退 nil 表。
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
	buildIDs := make(map[string]string, len(maps))
	seen := make(map[string]bool, len(maps))
	var lastErr error
	for _, m := range maps {
		if seen[m.path] {
			continue
		}
		seen[m.path] = true
		// Build ID 与符号表独立收集：文件被 strip（elfSymbols 报错）时
		// Build ID 照样入表，二者互不牵连。
		if id, ok, idErr := elfBuildIDPath(m.path); ok {
			buildIDs[m.path] = id
		} else if idErr != nil {
			lastErr = idErr
		}
		syms, err := elfSymbols(m.path)
		if err != nil {
			lastErr = err // 单个文件不可读不算整体失败（其余文件仍可用）
			continue
		}
		files[m.path] = syms
	}
	if len(files) == 0 && len(buildIDs) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("usersym: pid %d: no symbolizable mapping", pid)
		}
		return nil, lastErr
	}
	return &userSymTable{maps: maps, files: files, buildIDs: buildIDs}, nil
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
// 表存在但没有任何可符号化文件（全部被 strip、只剩 Build ID）时仍标
// raw-address——Build ID 只是关联键，不冒充符号。
func (t *userSymTable) symbolizationLabel() string {
	if t == nil || len(t.files) == 0 {
		return "kernel=kallsyms, user=raw-address"
	}
	return "kernel=kallsyms, user=elf-symtab"
}

// BuildIDList 返回 path → GNU Build ID 的列表形态（按 path 升序，确定性输出），
// 供 profile.artifact / profile.pprof 的 build_ids 字段上报。
func (t *userSymTable) BuildIDList() []map[string]any {
	out := make([]map[string]any, 0)
	if t == nil || len(t.buildIDs) == 0 {
		return out
	}
	out = make([]map[string]any, 0, len(t.buildIDs))
	paths := make([]string, 0, len(t.buildIDs))
	for p := range t.buildIDs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		out = append(out, map[string]any{"path": p, "build_id": t.buildIDs[p]})
	}
	return out
}

// BuildIDQuality 是 build-id 维度的质量标注（#62 判据 3：缺失显式标
// unsupported + 原因，绝不静默失败）：
//   - 表都没建起来（全机采样 / maps 读不到）→ unsupported + 该原因；
//   - 有映射但没有一个文件带 GNU Build ID → unsupported + 原因；
//   - 至少一个文件带 Build ID → valid（未带的文件在 build_ids 里缺席即事实）。
func (t *userSymTable) BuildIDQuality() (quality string, reason string) {
	if t == nil {
		return features.QualityUnsupported, "user mappings not loaded (whole-machine sampling or /proc/<pid>/maps unreadable)"
	}
	if len(t.buildIDs) == 0 {
		return features.QualityUnsupported, "no .note.gnu.build-id in mapped ELFs"
	}
	return features.QualityValid, ""
}
