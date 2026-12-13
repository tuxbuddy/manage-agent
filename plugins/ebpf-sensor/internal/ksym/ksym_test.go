package ksym

import (
	"errors"
	"strings"
	"testing"
)

type strSource string

func (s strSource) ReadAll() ([]byte, error) { return []byte(s), nil }

const fixture = `
ffff800008000000 T _text
ffff800008100000 t ip_rcv
ffff800008200000 T tcp_v4_rcv	[tcp]
ffff800008200100 b some_bss
ffff800009000000 W weak_sym
`

func TestParseAndResolve(t *testing.T) {
	tbl := NewSource(strSource(fixture))
	if err := tbl.Refresh(); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	// 精确命中。
	sym, ok, err := tbl.Resolve(0xffff800008100000)
	if err != nil || !ok || sym != "ip_rcv" {
		t.Fatalf("Resolve(精确) = (%q,%v,%v)", sym, ok, err)
	}
	// 偏移命中。
	sym, ok, _ = tbl.Resolve(0xffff800008100040)
	if !ok || sym != "ip_rcv+0x40" {
		t.Fatalf("Resolve(偏移) = (%q,%v)", sym, ok)
	}
	// 低于最低符号 → 无覆盖符号。
	_, ok, _ = tbl.Resolve(0x1000)
	if ok {
		t.Fatal("低于最低符号应 ok=false")
	}
}

func TestResolveOrHex(t *testing.T) {
	tbl := NewSource(strSource(fixture))
	_ = tbl.Refresh()
	text, unresolved := tbl.ResolveOrHex(0xffff800008200008)
	if unresolved || text != "tcp_v4_rcv+0x8" {
		t.Fatalf("ResolveOrHex = (%q,%v)", text, unresolved)
	}
	// 不可解析 → 十六进制回退且标注 unresolved（绝不伪造符号名）。
	text, unresolved = tbl.ResolveOrHex(0xdeadbeef)
	if !unresolved || text != "0xdeadbeef" {
		t.Fatalf("ResolveOrHex(不可解析) = (%q,%v)", text, unresolved)
	}
}

func TestSourceError(t *testing.T) {
	tbl := NewSource(errSource{})
	_, ok, err := tbl.Resolve(0xffff800008100000)
	if err == nil || ok {
		t.Fatalf("符号表不可读应返回错误: (%q,%v,%v)", "", ok, err)
	}
}

type errSource struct{}

func (errSource) ReadAll() ([]byte, error) { return nil, errors.New("permission denied") }

func TestParseSkipsUnresolvableAddresses(t *testing.T) {
	// kptr_restrict 下地址列为 0（或 0000000000000000）的行不参与解析。
	r := strings.NewReader("0000000000000000 T hidden\n00000000 t also_hidden\nffff800008000000 T visible\n")
	syms, err := Parse(r)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(syms) != 1 || syms[0].name != "visible" {
		t.Fatalf("应只保留可读地址符号: %+v", syms)
	}
}
