// Package ksym 实现内核地址 → 符号的用户态解析（/proc/kallsyms）。
//
// 解析规则：在按地址升序的符号表中找不大于目标地址的最近符号
// nearest，输出 "sym+0xOFFSET"；目标地址低于全部符号时返回空串（调用方
// 如实回退为十六进制原始地址，绝不伪造符号名）。
//
// /proc/kallsyms 的可读性与地址正确性依赖 kptr_restrict 与特权位
// （CAP_SYSLOG / root）：地址不可见时本包返回错误而非占位数据。
// 符号表在首次解析时加载并缓存；显式 Refresh 可重建（进程生命周期内
// 内核符号表不变，长驻进程无需周期刷新）。
//
// 常驻开销（manage-agent#52 常驻 RSS 门槛）：
//   - Shared()：进程级共享单表——offcpu/profile/reclaim 三个探针的栈符号化
//     共用同一份解析结果，杜绝同一份 kallsyms 在堆里存 2~3 份（Ubuntu 6.8
//     上单份即 10~20MB，是常驻 RSS 的最大单项）；
//   - 紧凑存储：符号名压进单个 []byte blob（addrs+spans 索引，不留每行
//     的地址/类型前缀文本）；
//   - 流式解析：FileSource 走 os.Open + 增量扫描，不再把整份 kallsyms
//     （20MB 级）一次性读进堆、更不再做 string(b) 全量拷贝。
package ksym

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Source 提供 kallsyms 文本（生产环境读 /proc/kallsyms，测试注入字符串）。
type Source interface {
	ReadAll() ([]byte, error)
}

// FileSource 从固定路径读取（默认 /proc/kallsyms）。
type FileSource struct {
	Path string
}

// ReadAll 实现 Source。
func (s FileSource) ReadAll() ([]byte, error) {
	b, err := os.ReadFile(s.path())
	if err != nil {
		return nil, err
	}
	return b, nil
}

// Open 是 FileSource 的流式读取（Refresh 优先走这里）：避免把整份
// kallsyms 一次性驻留进堆——大内核上该文件 20MB 级，是启动期与常驻期
// RSS 峰值的直接推手（#52）。
func (s FileSource) Open() (io.ReadCloser, error) {
	return os.Open(s.path())
}

func (s FileSource) path() string {
	if s.Path == "" {
		return "/proc/kallsyms"
	}
	return s.Path
}

// Table 是解析后的符号表（按地址升序，紧凑存储）：
//
//	addrs[i] 对应符号名 names[spans[2i]:spans[2i+1]]
//
// names 按扫描序落 blob（排序不搬动文本），spans 记录每名区间，符号名
// 只存正文一次。
type Table struct {
	mu     sync.RWMutex
	addrs  []uint64
	spans  []uint32 // 长度 = 2×len(addrs)
	names  []byte
	loaded bool
	src    Source
}

// New 构造以默认来源（/proc/kallsyms）解析的符号表。
func New() *Table { return &Table{src: FileSource{}} }

// NewSource 构造指定来源的符号表（测试注入）。
func NewSource(src Source) *Table { return &Table{src: src} }

// 共享单表：生产探针一律经 Shared() 取同一实例（#52）。
var (
	sharedOnce sync.Once
	sharedTbl  *Table
)

// Shared 返回进程级共享符号表。offcpu / profile / reclaim 的内核栈符号化
// 共用一份 /proc/kallsyms 解析结果；每个探针自持一份在大内核上是常驻
// RSS 的最大单项（#52 门槛实测归因）。
func Shared() *Table {
	sharedOnce.Do(func() { sharedTbl = New() })
	return sharedTbl
}

type symbol struct {
	addr uint64
	name string
}

// scanLines 逐行解析 kallsyms 文本，对每个有效符号回调 (addr, name)。
// 容忍无法解析的行（权限受限时地址段可能为 0 值占位，同样跳过）。
// name 仅在回调期间有效（指向本行文本），需要长期保留的调用方必须拷贝。
func scanLines(r io.Reader, fn func(addr uint64, name string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// 形如 "<addr> <type> <name> [module]"；少于 3 列即残行，跳过。
		if len(fields) < 3 {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue // 地址不可见（kptr_restrict）的行一律不参与解析
		}
		if err := fn(addr, fields[2]); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Parse 把 kallsyms 文本解析为按地址升序的符号切片（供测试与调用方做
// 离线对账；Table.Refresh 直接走 scanLines 压紧凑存储，不经本函数，
// 避免中间切片与行文本长期驻留）。容忍无法解析的行（权限受限时地址段
// 可能为 0 值占位，同样跳过）。
func Parse(r io.Reader) ([]symbol, error) {
	var out []symbol
	err := scanLines(r, func(addr uint64, name string) error {
		out = append(out, symbol{addr: addr, name: name})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].addr != out[j].addr {
			return out[i].addr < out[j].addr
		}
		return out[i].name < out[j].name
	})
	return out, nil
}

// openSource 优先走流式 Open（FileSource），否则回退 ReadAll（测试注入）。
func openSource(src Source) (io.Reader, io.Closer, error) {
	if o, ok := src.(interface {
		Open() (io.ReadCloser, error)
	}); ok {
		rc, err := o.Open()
		if err != nil {
			return nil, nil, err
		}
		return rc, rc, nil
	}
	b, err := src.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	return bytes.NewReader(b), nil, nil
}

// Refresh 重建符号表缓存：流式扫描直接压进紧凑存储（addrs + spans + 单块
// names），中途不保留 []symbol 中间切片——大内核上「行文本 + 中间切片 +
// blob」三份并存是启动期 RSS 峰值的主要来源（#52），这里保证任一时刻
// 符号数据只存在一份。
func (t *Table) Refresh() error {
	r, closer, err := openSource(t.src)
	if err != nil {
		return fmt.Errorf("ksym: read kallsyms: %w", err)
	}
	if closer != nil {
		defer closer.Close()
	}

	// refs 记录 (addr, names 内区间)；names 按扫描序落 blob，排序只重排
	// addrs/spans 索引，不搬动文本本体。
	type ref struct {
		addr       uint64
		start, end uint32
	}
	var (
		refs  []ref
		names = make([]byte, 0, 1<<20)
	)
	if err := scanLines(r, func(addr uint64, name string) error {
		if len(names)+len(name) > int(^uint32(0)) {
			return fmt.Errorf("ksym: symbol table exceeds 4GiB")
		}
		start := uint32(len(names))
		names = append(names, name...)
		refs = append(refs, ref{addr: addr, start: start, end: uint32(len(names))})
		return nil
	}); err != nil {
		return err
	}

	// 与 Parse 相同的排序口径：地址升序，同址按符号名升序（别名确定性）。
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].addr != refs[j].addr {
			return refs[i].addr < refs[j].addr
		}
		return bytes.Compare(names[refs[i].start:refs[i].end], names[refs[j].start:refs[j].end]) < 0
	})

	addrs := make([]uint64, len(refs))
	spans := make([]uint32, len(refs)*2)
	for i, rf := range refs {
		addrs[i] = rf.addr
		spans[i*2] = rf.start
		spans[i*2+1] = rf.end
	}

	t.mu.Lock()
	t.addrs = addrs
	t.spans = spans
	t.names = names
	t.loaded = true
	t.mu.Unlock()
	return nil
}

// ensure 加载符号表（首次调用时）。
func (t *Table) ensure() error {
	t.mu.RLock()
	loaded := t.loaded
	t.mu.RUnlock()
	if loaded {
		return nil
	}
	return t.Refresh()
}

// Resolve 把内核地址解析为 "sym+0xOFF"；无覆盖符号（地址低于全部符号或
// 符号表为空/不可读）时返回空串。第二个返回值表示符号表是否可用。
func (t *Table) Resolve(addr uint64) (string, bool, error) {
	if err := t.ensure(); err != nil {
		return "", false, err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.addrs) == 0 || addr < t.addrs[0] {
		return "", false, nil
	}
	// 二分找最后一个 addr_i <= addr 的符号。
	lo, hi := 0, len(t.addrs)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if t.addrs[mid] <= addr {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	name := string(t.names[t.spans[lo*2]:t.spans[lo*2+1]])
	off := addr - t.addrs[lo]
	if off == 0 {
		return name, true, nil
	}
	return fmt.Sprintf("%s+0x%x", name, off), true, nil
}

// ResolveOrHex 解析失败（含符号表不可读）时回退为十六进制地址。
// unresolved 为 true 表示未能符号化（调用方应在输出中如实标注）。
func (t *Table) ResolveOrHex(addr uint64) (text string, unresolved bool) {
	sym, ok, err := t.Resolve(addr)
	if err == nil && ok {
		return sym, false
	}
	return fmt.Sprintf("0x%x", addr), true
}
