package probes

import (
	"testing"

	"github.com/cilium/ebpf"
)

type fakeNestedMap struct {
	Hist *ebpf.Map `ebpf:"runq_hist"`
	Nil  *ebpf.Map `ebpf:"nil_map"`
}

type fakeProgObj struct {
	TpSwitch *ebpf.Program `ebpf:"tp_switch"`
	NoTag    *ebpf.Program
	NilProg  *ebpf.Program `ebpf:"nil_prog"`
}

type fakeObjects struct {
	fakeProgObj
	fakeNestedMap
	NotBPF int
}

// TestWalkObjects 验证反射遍历能穿透嵌套对象结构体、取 ebpf tag 名并跳过 nil。
func TestWalkObjects(t *testing.T) {
	objs := &fakeObjects{
		fakeProgObj: fakeProgObj{
			TpSwitch: &ebpf.Program{},
			NoTag:    &ebpf.Program{},
		},
		fakeNestedMap: fakeNestedMap{
			Hist: &ebpf.Map{},
		},
	}
	type item struct {
		kind, name string
		prog       bool
	}
	var got []item
	WalkObjects(objs, func(kind, name string, prog *ebpf.Program, m *ebpf.Map) {
		got = append(got, item{kind: kind, name: name, prog: prog != nil})
		if kind == "map" && m == nil {
			t.Errorf("map kind 应给 map 指针: %s", name)
		}
	})
	want := []item{
		{"program", "tp_switch", true},
		{"program", "NoTag", true},
		{"map", "runq_hist", false},
	}
	if len(got) != len(want) {
		t.Fatalf("WalkObjects 命中 = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("item[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	// nil 对象 / nil 回调安全。
	WalkObjects(nil, func(string, string, *ebpf.Program, *ebpf.Map) { t.Fatal("nil 不应回调") })
	WalkObjects(objs, nil)
}
