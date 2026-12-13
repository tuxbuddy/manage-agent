package profile

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
)

// ---- /proc/<pid>/maps 解析 ----

const mapsFixture = `00400000-00452000 r-xp 00000000 08:01 1234 /usr/bin/demo
00651000-00652000 r--p 00051000 08:01 1234 /usr/bin/demo
00652000-00653000 rw-p 00052000 08:01 1234 /usr/bin/demo
7f0000000000-7f0000021000 r-xp 00000000 08:01 5678 /usr/lib/libc.so.6
7f1000000000-7f1000021000 r-xp 00001000 08:01 9012 /opt/my app/bin/tool (deleted)
7f1234000000-7f1234021000 rw-p 00000000 00:00 0
7ffd12345000-7ffd12366000 rw-p 00000000 00:00 0 [stack]
7ffd12366000-7ffd12369000 r-xp 00000000 00:00 0 [vdso]
malformed-line-without-range
7f2000000000-7f2000001000 r-xp zzz not-hex 0 /bad/path
`

func TestParseProcMaps(t *testing.T) {
	maps := parseProcMaps([]byte(mapsFixture))

	// 只保留「可执行 + 有文件路径」的映射：vdso/堆栈/匿名/坏行全部剔除。
	paths := make([]string, 0, len(maps))
	for _, m := range maps {
		paths = append(paths, m.path)
	}
	want := []string{
		"/usr/bin/demo",
		"/usr/lib/libc.so.6",
		"/opt/my app/bin/tool", // 空格路径 + "(deleted)" 剥离
	}
	if len(paths) != len(want) {
		t.Fatalf("映射数 = %d (%v), want %d", len(paths), paths, len(want))
	}
	for i, w := range want {
		if paths[i] != w {
			t.Errorf("maps[%d].path = %q, want %q", i, paths[i], w)
		}
	}
	// 按 start 升序。
	for i := 1; i < len(maps); i++ {
		if maps[i-1].start >= maps[i].start {
			t.Fatalf("maps 未按 start 升序: %+v", maps)
		}
	}
	// 只读段（r--p）不得入选。
	for _, m := range maps {
		if m.start == 0x651000 {
			t.Fatal("只读段不应入选")
		}
	}
	// 非法输入不 panic。
	if got := parseProcMaps(nil); len(got) != 0 {
		t.Fatalf("空输入应得空表: %v", got)
	}
}

// ---- 符号解析 ----

func demoTable() *userSymTable {
	return &userSymTable{
		maps: []userMapping{
			{start: 0x400000, end: 0x500000, off: 0, path: "/usr/bin/demo"},
			// 带非零文件偏移的映射（模拟 .text 不在文件头）。
			{start: 0x7f0000000000, end: 0x7f0000021000, off: 0x1000, path: "/usr/lib/libc.so.6"},
		},
		files: map[string][]userSymbol{
			"/usr/bin/demo": {
				{fileOff: 0x1000, size: 0x50, name: "main"},
				{fileOff: 0x1050, size: 0x80, name: "work"},
				{fileOff: 0x1200, size: 0, name: "asm_label"}, // size 未知，下一符号 0x1300
				{fileOff: 0x1300, size: 0x20, name: "tail"},
			},
			"/usr/lib/libc.so.6": {
				{fileOff: 0x5000, size: 0x100, name: "memcpy"},
			},
		},
	}
}

func TestUserSymResolve(t *testing.T) {
	tbl := demoTable()
	cases := []struct {
		pc   uint64
		want string
		ok   bool
	}{
		{0x401000, "main", true},
		{0x401010, "main+0x10", true},
		{0x40104f, "main+0x4f", true},
		{0x401050, "work", true}, // 恰好落在下一函数入口
		{0x401090, "work+0x40", true},
		{0x4010d0, "", false}, // delta == size：已越过函数末尾
		{0x401200, "asm_label", true},
		{0x401208, "asm_label+0x8", true}, // size 未知：gap=0x100 内仍归因
		{0x4012f8, "asm_label+0xf8", true},
		{0x401300, "tail", true},
		{0x400000, "", false}, // 落在首个符号之前
		{0x600000, "", false}, // 不在任何映射内
		{0, "", false},
		// 非零文件偏移映射：foff = pc - start + off
		{0x7f0000000000 + 0x4000, "memcpy", true},
		{0x7f0000000000 + 0x4050, "memcpy+0x50", true},
		{0x7f0000000000 + 0x4100, "", false},
		{0x7f0000000000 + 0x100, "", false}, // 映射内但在符号之前
	}
	for _, c := range cases {
		got, ok := tbl.Resolve(c.pc)
		if ok != c.ok || got != c.want {
			t.Errorf("Resolve(0x%x) = (%q, %v), want (%q, %v)", c.pc, got, ok, c.want, c.ok)
		}
	}
	// nil 表（未启用/加载失败）必须安静回退，不得 panic。
	var nilTbl *userSymTable
	if s, ok := nilTbl.Resolve(0x401000); ok || s != "" {
		t.Fatalf("nil 表应返回不匹配: (%q, %v)", s, ok)
	}
}

func TestFoldChainUsesUserSymbols(t *testing.T) {
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), usersyms: demoTable()}
	// 用户帧走 ELF 符号，内核帧走 kallsyms，未知帧回退十六进制。
	got := p.foldChain([]uint64{0x401010, 0xffff800008100040, 0x9abc000})
	want := "main+0x10;ip_rcv+0x40;0x9abc000"
	if got != want {
		t.Fatalf("foldChain = %q, want %q", got, want)
	}
}

func TestSymbolizationLabel(t *testing.T) {
	var nilTbl *userSymTable
	if got := nilTbl.symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("nil label = %q", got)
	}
	if got := demoTable().symbolizationLabel(); got != "kernel=kallsyms, user=elf-symtab" {
		t.Fatalf("启用 label = %q", got)
	}
}

// ---- 加载失败回退 ----

func TestLoadUserSymTableMapsUnreadable(t *testing.T) {
	orig := readProcMaps
	defer func() { readProcMaps = orig }()
	readProcMaps = func(pid int) ([]byte, error) {
		return nil, fmt.Errorf("permission denied")
	}
	if tbl, err := loadUserSymTable(4242); err == nil || tbl != nil {
		t.Fatalf("maps 不可读应返回错误与 nil 表: tbl=%v err=%v", tbl, err)
	}
	// 非法 pid 直接拒绝，不发起 IO。
	if _, err := loadUserSymTable(-1); err == nil {
		t.Fatal("pid<0 应报错")
	}
}

func TestLoadUserSymTableNoExecutableMapping(t *testing.T) {
	orig := readProcMaps
	defer func() { readProcMaps = orig }()
	readProcMaps = func(pid int) ([]byte, error) {
		return []byte("7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]\n"), nil
	}
	if _, err := loadUserSymTable(1); err == nil {
		t.Fatal("无可执行文件映射应报错")
	}
}

// TestELFUnreadableFallsBack ELF 打不开时整体回退（nil 表 + 十六进制），不 panic。
func TestELFUnreadableFallsBack(t *testing.T) {
	origRead, origOpen := readProcMaps, openELF
	defer func() { readProcMaps, openELF = origRead, origOpen }()
	readProcMaps = func(pid int) ([]byte, error) {
		return []byte("00400000-00452000 r-xp 00000000 00:00 1 /nonexistent/binary\n"), nil
	}
	openELF = func(name string) (*elf.File, error) { return nil, fmt.Errorf("EACCES") }
	if tbl, err := loadUserSymTable(1); err == nil || tbl != nil {
		t.Fatalf("ELF 不可读应回退: tbl=%v err=%v", tbl, err)
	}
}

// TestReadProcMapsSelf 走真实 /proc 路径（仅 Linux）：能读到本进程的可执行文件映射。
func TestReadProcMapsSelf(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("需要 /proc/<pid>/maps")
	}
	raw, err := readProcMaps(os.Getpid())
	if err != nil {
		t.Fatalf("readProcMaps(self): %v", err)
	}
	maps := parseProcMaps(raw)
	if len(maps) == 0 {
		t.Fatalf("本进程应至少有一条可执行文件映射:\n%s", raw)
	}
}

// ---- 真实 ELF 解析（自带 fixture，不依赖宿主机二进制格式） ----

// writeELFFixture 生成一个最小但完全合法的 ELF64：1 个 PT_LOAD + .symtab/.strtab。
// go test 链接的测试二进制带 -s（无 .symtab），宿主平台又各不相同（macOS 是
// Mach-O），因此用 fixture 才能在任何平台稳定验证 ELF 解析与 vaddr→文件偏移换算。
//
// 布局：Ehdr(64) Phdr(56) … .text@0x200(0x100) .symtab .strtab .shstrtab Shdrs
// PT_LOAD: p_offset=0x200, p_vaddr=0x400000 ⇒ 文件偏移 = vaddr - 0x400000 + 0x200。
func writeELFFixture(t *testing.T) string {
	t.Helper()

	const (
		phoff     = 64
		textOff   = 0x200
		textSize  = 0x100
		textVaddr = 0x400000
		shnum     = 5
		shentsize = 64
	)
	strtab := []byte("\x00foo\x00bar\x00baz\x00qux\x00")
	shstrtab := []byte("\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00")

	// 符号（index 0 必须是全零 null 符号）。
	type sym struct {
		name  string
		value uint64
		size  uint64
	}
	syms := []sym{
		{},
		{"foo", textVaddr + 0x10, 0x20},
		{"bar", textVaddr + 0x40, 0x30},
		{"baz", textVaddr + 0x80, 0}, // size 未知：只按「到下一符号的距离」归因
		{"qux", textVaddr + 0x90, 0x10},
	}
	nameOff := func(tbl []byte, name string) uint32 {
		for i := 0; i < len(tbl); {
			start := i
			for i < len(tbl) && tbl[i] != 0 {
				i++
			}
			if string(tbl[start:i]) == name {
				return uint32(start)
			}
			i++ // 跳过结尾 NUL
		}
		t.Fatalf("fixture 字符串表缺 %q", name)
		return 0
	}

	symtabOff := textOff + textSize
	strtabOff := symtabOff + 24*len(syms)
	shstrtabOff := strtabOff + len(strtab)
	shoff := (shstrtabOff + len(shstrtab) + 7) &^ 7

	buf := make([]byte, shoff+shnum*shentsize)
	bo := binary.LittleEndian

	// ELF 头。
	copy(buf[0:16], []byte{0x7f, 'E', 'L', 'F', 2 /*ELFCLASS64*/, 1 /*ELFDATA2LSB*/, 1, 0})
	bo.PutUint16(buf[16:18], 2)             // e_type = ET_EXEC
	bo.PutUint16(buf[18:20], 62)            // e_machine = EM_X86_64
	bo.PutUint32(buf[20:24], 1)             // e_version
	bo.PutUint64(buf[32:40], phoff)         // e_phoff
	bo.PutUint64(buf[40:48], uint64(shoff)) // e_shoff
	bo.PutUint16(buf[52:54], 64)            // e_ehsize
	bo.PutUint16(buf[54:56], 56)            // e_phentsize
	bo.PutUint16(buf[56:58], 1)             // e_phnum
	bo.PutUint16(buf[58:60], shentsize)     // e_shentsize
	bo.PutUint16(buf[60:62], shnum)         // e_shnum
	bo.PutUint16(buf[62:64], 4)             // e_shstrndx

	// PT_LOAD。
	ph := buf[phoff : phoff+56]
	bo.PutUint32(ph[0:4], 1)           // p_type = PT_LOAD
	bo.PutUint32(ph[4:8], 5)           // p_flags = R|X
	bo.PutUint64(ph[8:16], textOff)    // p_offset
	bo.PutUint64(ph[16:24], textVaddr) // p_vaddr
	bo.PutUint64(ph[24:32], textVaddr) // p_paddr
	bo.PutUint64(ph[32:40], textSize)  // p_filesz
	bo.PutUint64(ph[40:48], textSize)  // p_memsz
	bo.PutUint64(ph[48:56], 0x1000)    // p_align

	// .symtab。
	for i, s := range syms {
		e := buf[symtabOff+i*24 : symtabOff+(i+1)*24]
		if s.name != "" {
			bo.PutUint32(e[0:4], nameOff(strtab, s.name))
			e[4] = (1 << 4) | 2     // STB_GLOBAL | STT_FUNC
			bo.PutUint16(e[6:8], 1) // shndx = .text
		}
		bo.PutUint64(e[8:16], s.value)
		bo.PutUint64(e[16:24], s.size)
	}
	copy(buf[strtabOff:], strtab)
	copy(buf[shstrtabOff:], shstrtab)

	// 节头：0=NULL, 1=.text, 2=.symtab, 3=.strtab, 4=.shstrtab。
	shdr := func(idx int, name string, typ uint32, flags uint64, addr, off, size uint64,
		link, info uint32, align, entsize uint64) {
		e := buf[shoff+idx*shentsize : shoff+(idx+1)*shentsize]
		bo.PutUint32(e[0:4], nameOff(shstrtab, name))
		bo.PutUint32(e[4:8], typ)
		bo.PutUint64(e[8:16], flags)
		bo.PutUint64(e[16:24], addr)
		bo.PutUint64(e[24:32], off)
		bo.PutUint64(e[32:40], size)
		bo.PutUint32(e[40:44], link)
		bo.PutUint32(e[44:48], info)
		bo.PutUint64(e[48:56], align)
		bo.PutUint64(e[56:64], entsize)
	}
	shdr(1, ".text", 1 /*SHT_PROGBITS*/, 6 /*ALLOC|EXEC*/, textVaddr, textOff, textSize, 0, 0, 16, 0)
	shdr(2, ".symtab", 2 /*SHT_SYMTAB*/, 0, 0, uint64(symtabOff), uint64(24*len(syms)), 3, 1, 8, 24)
	shdr(3, ".strtab", 3 /*SHT_STRTAB*/, 0, 0, uint64(strtabOff), uint64(len(strtab)), 0, 0, 1, 0)
	shdr(4, ".shstrtab", 3 /*SHT_STRTAB*/, 0, 0, uint64(shstrtabOff), uint64(len(shstrtab)), 0, 0, 1, 0)

	path := filepath.Join(t.TempDir(), "fixture.so")
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("写 fixture: %v", err)
	}
	// 自检：fixture 必须能被 debug/elf 打开，否则测试本身是错的。
	f, err := elf.Open(path)
	if err != nil {
		t.Fatalf("debug/elf 打不开自建 fixture: %v", err)
	}
	_ = f.Close()
	return path
}

func TestELFSymbolsFixture(t *testing.T) {
	path := writeELFFixture(t)
	syms, err := elfSymbols(path)
	if err != nil {
		t.Fatalf("elfSymbols: %v", err)
	}
	// vaddr→文件偏移：0x400010 → 0x200 + 0x10 = 0x210。
	want := []userSymbol{
		{fileOff: 0x210, size: 0x20, name: "foo"},
		{fileOff: 0x240, size: 0x30, name: "bar"},
		{fileOff: 0x280, size: 0, name: "baz"},
		{fileOff: 0x290, size: 0x10, name: "qux"},
	}
	if len(syms) != len(want) {
		t.Fatalf("符号数 = %d (%+v), want %d", len(syms), syms, len(want))
	}
	for i, w := range want {
		if syms[i] != w {
			t.Errorf("syms[%d] = %+v, want %+v", i, syms[i], w)
		}
	}
}

// TestLoadUserSymTableFixture 端到端：注入 maps（指向 fixture）→ 解析 ELF → 解析 PC。
func TestLoadUserSymTableFixture(t *testing.T) {
	path := writeELFFixture(t)
	const mapStart = 0x7f0000000000
	// 映射文件偏移 0x200（.text 起点）落在 mapStart。
	line := fmt.Sprintf("%x-%x r-xp 00000200 00:00 0 %s\n", mapStart, mapStart+0x1000, path)

	orig := readProcMaps
	defer func() { readProcMaps = orig }()
	readProcMaps = func(pid int) ([]byte, error) { return []byte(line), nil }

	tbl, err := loadUserSymTable(1)
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	// foff = pc - start + 0x200；foo 的 foff=0x210 ⇒ pc = start + 0x10。
	cases := []struct {
		pc   uint64
		want string
		ok   bool
	}{
		{mapStart + 0x10, "foo", true},
		{mapStart + 0x14, "foo+0x4", true},
		{mapStart + 0x40, "bar", true},
		{mapStart + 0x80, "baz", true},     // size 未知，但下一符号 qux 距离 0x10
		{mapStart + 0x88, "baz+0x8", true}, // gap 内
		{mapStart + 0x90, "qux", true},
		{mapStart + 0xa0, "", false}, // 越过 qux 末尾
		{mapStart + 0x00, "", false}, // .text 之前（文件偏移 0x200 < foo 的 0x210）
		{mapStart + 0x2000, "", false},
	}
	for _, c := range cases {
		got, ok := tbl.Resolve(c.pc)
		if ok != c.ok || got != c.want {
			t.Errorf("Resolve(0x%x) = (%q, %v), want (%q, %v)", c.pc, got, ok, c.want, c.ok)
		}
	}
	if got := tbl.symbolizationLabel(); got != "kernel=kallsyms, user=elf-symtab" {
		t.Fatalf("label = %q", got)
	}
}
