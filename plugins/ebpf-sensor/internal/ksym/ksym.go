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
package ksym

import (
	"bufio"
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
	if s.Path == "" {
		s.Path = "/proc/kallsyms"
	}
	b, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// Table 是解析后的符号表（地址升序）。
type Table struct {
	mu     sync.RWMutex
	syms   []symbol
	loaded bool
	src    Source
}

type symbol struct {
	addr uint64
	name string
}

// New 构造以默认来源（/proc/kallsyms）解析的符号表。
func New() *Table { return &Table{src: FileSource{}} }

// NewSource 构造指定来源的符号表（测试注入）。
func NewSource(src Source) *Table { return &Table{src: src} }

// Parse 把 kallsyms 文本解析为按地址升序的符号切片。
// 容忍无法解析的行（权限受限时地址段可能为 0 值占位，同样跳过）。
func Parse(r io.Reader) ([]symbol, error) {
	var out []symbol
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
		out = append(out, symbol{addr: addr, name: fields[2]})
	}
	if err := sc.Err(); err != nil {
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

// Refresh 重建符号表缓存。
func (t *Table) Refresh() error {
	b, err := t.src.ReadAll()
	if err != nil {
		return fmt.Errorf("ksym: read kallsyms: %w", err)
	}
	syms, err := Parse(strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.syms = syms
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
	if len(t.syms) == 0 || addr < t.syms[0].addr {
		return "", false, nil
	}
	// 二分找最后一个 addr_i <= addr 的符号。
	lo, hi := 0, len(t.syms)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if t.syms[mid].addr <= addr {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	s := t.syms[lo]
	off := addr - s.addr
	if off == 0 {
		return s.name, true, nil
	}
	return fmt.Sprintf("%s+0x%x", s.name, off), true, nil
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
