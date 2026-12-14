package profile

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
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
	if tbl, err := loadUserSymTable(4242, debuginfoOptions{}); err == nil || tbl != nil {
		t.Fatalf("maps 不可读应返回错误与 nil 表: tbl=%v err=%v", tbl, err)
	}
	// 非法 pid 直接拒绝，不发起 IO。
	if _, err := loadUserSymTable(-1, debuginfoOptions{}); err == nil {
		t.Fatal("pid<0 应报错")
	}
}

func TestLoadUserSymTableNoExecutableMapping(t *testing.T) {
	orig := readProcMaps
	defer func() { readProcMaps = orig }()
	readProcMaps = func(pid int) ([]byte, error) {
		return []byte("7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]\n"), nil
	}
	if _, err := loadUserSymTable(1, debuginfoOptions{}); err == nil {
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
	if tbl, err := loadUserSymTable(1, debuginfoOptions{}); err == nil || tbl != nil {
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

// elfFixture 是 writeELFFixtureOpts 的选项（#62 Build ID 用例复用同一套
// fixture 构造）：
//   - buildID 非 nil → 追加 GNU Build ID note；
//   - strip          → 省略 .symtab/.strtab（模拟 strip 后只剩 Build ID 的二进制）；
//   - noteSegment    → note 走 PT_NOTE 程序头而非 .note.gnu.build-id 节
//     （模拟节头被剥离的形态，覆盖 elfBuildID 的段扫描回退路径）。
type elfFixture struct {
	buildID     []byte
	strip       bool
	noteSegment bool
}

// writeELFFixture 生成一个最小但完全合法的 ELF64：1 个 PT_LOAD + .symtab/.strtab。
// go test 链接的测试二进制带 -s（无 .symtab），宿主平台又各不相同（macOS 是
// Mach-O），因此用 fixture 才能在任何平台稳定验证 ELF 解析与 vaddr→文件偏移换算。
//
// 布局：Ehdr(64) Phdr(56) … .text@0x200(0x100) [.symtab .strtab] [note] .shstrtab Shdrs
// PT_LOAD: p_offset=0x200, p_vaddr=0x400000 ⇒ 文件偏移 = vaddr - 0x400000 + 0x200。
func writeELFFixture(t *testing.T) string {
	return writeELFFixtureOpts(t, elfFixture{})
}

func writeELFFixtureOpts(t *testing.T, opt elfFixture) string {
	t.Helper()

	const (
		phoff     = 64
		textOff   = 0x200
		textSize  = 0x100
		textVaddr = 0x400000
		shentsize = 64
	)
	if opt.noteSegment && opt.buildID == nil {
		t.Fatal("noteSegment 需要同时给出 buildID")
	}
	strtab := []byte("\x00foo\x00bar\x00baz\x00qux\x00")

	// 节名表按需组装（顺序即节头表顺序，0 号恒为 NULL）。
	noteInSection := opt.buildID != nil && !opt.noteSegment
	names := []string{".text"}
	if !opt.strip {
		names = append(names, ".symtab", ".strtab")
	}
	if noteInSection {
		names = append(names, ".note.gnu.build-id")
	}
	names = append(names, ".shstrtab")
	shstrtab := []byte{0}
	for _, n := range names {
		shstrtab = append(shstrtab, n...)
		shstrtab = append(shstrtab, 0)
	}
	shnum := uint16(len(names) + 1)
	shstrndx := uint16(len(names)) // .shstrtab 恒为最后一个节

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

	// 顺序布局：.text → [.symtab .strtab] → [note] → .shstrtab → Shdrs（8 对齐）。
	noteLen := 0
	if opt.buildID != nil {
		noteLen = 16 + len(opt.buildID) // note 头 12 + name "GNU\0" 4 + desc
	}
	cursor := textOff + textSize
	symtabOff := cursor
	if !opt.strip {
		cursor += 24 * len(syms)
	}
	strtabOff := cursor
	if !opt.strip {
		cursor += len(strtab)
	}
	noteOff := cursor
	cursor += noteLen
	shstrtabOff := cursor
	cursor += len(shstrtab)
	shoff := (cursor + 7) &^ 7

	phnum := 1
	if opt.noteSegment {
		phnum = 2
	}
	buf := make([]byte, shoff+int(shnum)*shentsize)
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
	bo.PutUint16(buf[56:58], uint16(phnum)) // e_phnum
	bo.PutUint16(buf[58:60], shentsize)     // e_shentsize
	bo.PutUint16(buf[60:62], shnum)         // e_shnum
	bo.PutUint16(buf[62:64], shstrndx)      // e_shstrndx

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

	// PT_NOTE（noteSegment 形态：节头剥离时 elfBuildID 走段扫描回退）。
	if opt.noteSegment {
		pn := buf[phoff+56 : phoff+112]
		bo.PutUint32(pn[0:4], 4) // p_type = PT_NOTE
		bo.PutUint32(pn[4:8], 4) // p_flags = PF_R
		bo.PutUint64(pn[8:16], uint64(noteOff))
		bo.PutUint64(pn[32:40], uint64(noteLen))
		bo.PutUint64(pn[40:48], uint64(noteLen))
		bo.PutUint64(pn[48:56], 4)
	}

	// .symtab / .strtab（strip 形态不写）。
	if !opt.strip {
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
	}
	copy(buf[shstrtabOff:], shstrtab)

	// GNU Build ID note（节形态写进 .note.gnu.build-id，段形态只落字节供
	// PT_NOTE 程序头引用——两条路径共用同一段 note 数据）。
	if opt.buildID != nil {
		nb := buf[noteOff : noteOff+noteLen]
		bo.PutUint32(nb[0:4], 4)                        // namesz（"GNU\0"）
		bo.PutUint32(nb[4:8], uint32(len(opt.buildID))) // descsz
		bo.PutUint32(nb[8:12], ntGNUBuildID)            // type = NT_GNU_BUILD_ID
		copy(nb[12:16], "GNU\x00")
		copy(nb[16:], opt.buildID)
	}

	// 节头：0=NULL，其余按 names 顺序（.text [.symtab .strtab] [note] .shstrtab）。
	idx := 1
	shdr := func(name string, typ uint32, flags uint64, addr, off, size uint64,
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
		idx++
	}
	shdr(".text", 1 /*SHT_PROGBITS*/, 6 /*ALLOC|EXEC*/, textVaddr, textOff, textSize, 0, 0, 16, 0)
	if !opt.strip {
		// .symtab 的 sh_link 指向 .strtab（本布局恒为 3 号节）。
		shdr(".symtab", 2 /*SHT_SYMTAB*/, 0, 0, uint64(symtabOff), uint64(24*len(syms)), 3, 1, 8, 24)
		shdr(".strtab", 3 /*SHT_STRTAB*/, 0, 0, uint64(strtabOff), uint64(len(strtab)), 0, 0, 1, 0)
	}
	if noteInSection {
		shdr(".note.gnu.build-id", 7 /*SHT_NOTE*/, 0, 0, uint64(noteOff), uint64(noteLen), 0, 0, 4, 0)
	}
	shdr(".shstrtab", 3 /*SHT_STRTAB*/, 0, 0, uint64(shstrtabOff), uint64(len(shstrtab)), 0, 0, 1, 0)
	if idx != int(shnum) {
		t.Fatalf("节头数不一致: 写了 %d, 声明 %d", idx-1, shnum-1)
	}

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

	tbl, err := loadUserSymTable(1, debuginfoOptions{})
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

// ---- GNU Build ID（#62） ----

// fixtureBuildID 是 20 字节样例 Build ID（GNU 惯例 sha1 长度）。
func fixtureBuildID() []byte {
	b := make([]byte, 20)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// fixtureBuildIDHex 是 fixtureBuildID 的十六进制形态。
const fixtureBuildIDHex = "0102030405060708090a0b0c0d0e0f1011121314"

// noteBytes 手工拼一条 ELF note（4 字节对齐），覆盖 parseBuildIDNotes 的字节级解析。
func noteBytes(bo binary.ByteOrder, typ uint32, name string, desc []byte) []byte {
	nameb := append([]byte(name), 0)
	var hdr [12]byte
	bo.PutUint32(hdr[0:4], uint32(len(nameb)))
	bo.PutUint32(hdr[4:8], uint32(len(desc)))
	bo.PutUint32(hdr[8:12], typ)
	buf := append([]byte{}, hdr[:]...)
	buf = append(buf, nameb...)
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	buf = append(buf, desc...)
	for len(buf)%4 != 0 {
		buf = append(buf, 0)
	}
	return buf
}

func TestParseBuildIDNotes(t *testing.T) {
	le := binary.LittleEndian
	id := fixtureBuildID()

	data := noteBytes(le, ntGNUBuildID, "GNU", id)
	if got, ok := parseBuildIDNotes(le, data); !ok || got != fixtureBuildIDHex {
		t.Fatalf("parseBuildIDNotes = (%q, %v), want %q", got, ok, fixtureBuildIDHex)
	}

	// 大端 note：字节序跟随 ELF 头，不硬编码小端。
	be := binary.BigEndian
	if got, ok := parseBuildIDNotes(be, noteBytes(be, ntGNUBuildID, "GNU", id)); !ok || got != fixtureBuildIDHex {
		t.Fatalf("大端解析 = (%q, %v), want %q", got, ok, fixtureBuildIDHex)
	}

	// 类型 / name 不对 → 不命中（绝不把别的 note 当 Build ID）。
	if _, ok := parseBuildIDNotes(le, noteBytes(le, 1, "GNU", id)); ok {
		t.Fatal("非 NT_GNU_BUILD_ID 不应命中")
	}
	if _, ok := parseBuildIDNotes(le, noteBytes(le, ntGNUBuildID, "FOO", id)); ok {
		t.Fatal("非 GNU name 不应命中")
	}

	// 截断与损坏输入：不命中且不越界。
	for _, bad := range [][]byte{
		nil,
		{1, 2, 3},
		append([]byte{}, data[:len(data)-1]...), // desc 被截断
	} {
		if _, ok := parseBuildIDNotes(le, bad); ok {
			t.Fatalf("损坏输入不应命中: %x", bad)
		}
	}
	// 声称超长 namesz → 判失败而不是按声明长度越界读。
	huge := []byte{0xff, 0xff, 0xff, 0x7f, 4, 0, 0, 0, 3, 0, 0, 0, 'G', 'N', 'U', 0}
	if _, ok := parseBuildIDNotes(le, huge); ok {
		t.Fatal("越界 namesz 应判失败")
	}
}

// TestELFBUILDIDSection 节形态：.note.gnu.build-id 直接解析出 hex。
func TestELFBUILDIDSection(t *testing.T) {
	path := writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID()})
	id, ok, err := elfBuildIDPath(path)
	if err != nil {
		t.Fatalf("elfBuildIDPath: %v", err)
	}
	if !ok || id != fixtureBuildIDHex {
		t.Fatalf("节形态 Build ID = (%q, %v), want %q", id, ok, fixtureBuildIDHex)
	}
}

// TestELFBUILDIDSegmentFallback 节头剥离形态：note 只在 PT_NOTE 段里，
// elfBuildID 走段扫描回退仍要解析出来。
func TestELFBUILDIDSegmentFallback(t *testing.T) {
	path := writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID(), noteSegment: true})
	id, ok, err := elfBuildIDPath(path)
	if err != nil {
		t.Fatalf("elfBuildIDPath: %v", err)
	}
	if !ok || id != fixtureBuildIDHex {
		t.Fatalf("PT_NOTE 回退 Build ID = (%q, %v), want %q", id, ok, fixtureBuildIDHex)
	}
}

// TestELFBUILDIDMissing 没有 note 的 ELF → ok=false 且无错误
// （缺 Build ID 不是 IO 错误，由 BuildIDQuality 显式标注）。
func TestELFBUILDIDMissing(t *testing.T) {
	path := writeELFFixture(t)
	id, ok, err := elfBuildIDPath(path)
	if err != nil {
		t.Fatalf("elfBuildIDPath: %v", err)
	}
	if ok {
		t.Fatalf("无 note 的 fixture 不应报 Build ID: %q", id)
	}
}

// TestLoadUserSymTableStrippedBuildID #62 判据 2：strip 后只剩 Build ID 的
// 二进制也要建表（build_ids 可关联符号源），符号解析逐帧回退十六进制、
// symbolization 如实标 raw-address，绝不冒充 elf-symtab。
func TestLoadUserSymTableStrippedBuildID(t *testing.T) {
	path := writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID(), strip: true})
	const mapStart = 0x7f0000000000
	line := fmt.Sprintf("%x-%x r-xp 00000200 00:00 0 %s\n", mapStart, mapStart+0x1000, path)

	orig := readProcMaps
	defer func() { readProcMaps = orig }()
	readProcMaps = func(pid int) ([]byte, error) { return []byte(line), nil }

	tbl, err := loadUserSymTable(1, debuginfoOptions{})
	if err != nil {
		t.Fatalf("只剩 Build ID 的二进制也应建表: %v", err)
	}
	ids := tbl.BuildIDList()
	if len(ids) != 1 || ids[0]["path"] != path || ids[0]["build_id"] != fixtureBuildIDHex {
		t.Fatalf("build_ids = %v", ids)
	}
	if q, reason := tbl.BuildIDQuality(); q != features.QualityValid || reason != "" {
		t.Fatalf("BuildIDQuality = (%q, %q), want valid", q, reason)
	}
	if got := tbl.symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("symbolization = %q（无符号不得标 elf-symtab）", got)
	}
	// 无符号表：PC 解析必须回退，绝不编造符号名。
	if s, ok := tbl.Resolve(mapStart + 0x10); ok {
		t.Fatalf("strip 后不应解析出符号: %q", s)
	}
}

// TestBuildIDQualityUnsupported #62 判据 3：无 Build ID 显式 unsupported + 原因。
func TestBuildIDQualityUnsupported(t *testing.T) {
	var nilTbl *userSymTable
	if q, reason := nilTbl.BuildIDQuality(); q != features.QualityUnsupported || reason == "" {
		t.Fatalf("nil 表 = (%q, %q), want unsupported + 原因", q, reason)
	}
	if ids := nilTbl.BuildIDList(); len(ids) != 0 {
		t.Fatalf("nil 表 build_ids 应为空: %v", ids)
	}
	// 有符号但没有 Build ID：同样 unsupported，原因指名 .note.gnu.build-id。
	tbl := &userSymTable{files: map[string][]userSymbol{"/x": {{name: "f"}}}}
	if q, reason := tbl.BuildIDQuality(); q != features.QualityUnsupported || !strings.Contains(reason, ".note.gnu.build-id") {
		t.Fatalf("无 Build ID = (%q, %q)", q, reason)
	}
	if ids := tbl.BuildIDList(); len(ids) != 0 {
		t.Fatalf("无 Build ID 时 build_ids 应为空: %v", ids)
	}
}
