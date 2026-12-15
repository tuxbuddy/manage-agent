package probes

// resources.go 提供探针已加载 BPF 对象的自省辅助（manage-agent#83 开销自观测）。
//
// bpf2go 生成的 *Objects 结构体把每个 *ebpf.Program / *ebpf.Map 按导出字段
// 挂在（嵌套的）导出字段上，字段的 `ebpf` tag 即 BPF 对象名。各探针只需在
// 持锁状态下把 p.objs 交给 WalkObjects，即可让开销采样器统一遍历，无需在
// 开销侧硬编码每个探针的对象字段名。

import (
	"reflect"

	"github.com/cilium/ebpf"
)

var (
	programPtrType = reflect.TypeOf((*ebpf.Program)(nil))
	mapPtrType     = reflect.TypeOf((*ebpf.Map)(nil))
)

// ResourceWalker 是探针可选实现的资源遍历接口（#83 开销自观测）。
type ResourceWalker interface {
	WalkResources(visit func(kind, name string, prog *ebpf.Program, m *ebpf.Map))
}

// WalkObjects 深度遍历 bpf2go 生成的对象结构体，对每个非 nil 的
// *ebpf.Program / *ebpf.Map 调用 visit。
//
// kind 为 "program" 或 "map"；name 优先取字段的 `ebpf` tag（与 BPF 对象名
// 一致），缺失时退回 Go 字段名。遍历顺序按字段声明顺序（确定性）。
func WalkObjects(objs any, visit func(kind, name string, prog *ebpf.Program, m *ebpf.Map)) {
	if objs == nil || visit == nil {
		return
	}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		if !v.IsValid() {
			return
		}
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			// 叶类型本身就是 *ebpf.Program / *ebpf.Map，不做深入。
			if v.Type() == programPtrType || v.Type() == mapPtrType {
				return
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return
		}
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			ft := t.Field(i)
			fv := v.Field(i)
			switch fv.Type() {
			case programPtrType:
				if fv.IsNil() {
					continue
				}
				visit("program", fieldObjectName(ft), fv.Interface().(*ebpf.Program), nil)
			case mapPtrType:
				if fv.IsNil() {
					continue
				}
				visit("map", fieldObjectName(ft), nil, fv.Interface().(*ebpf.Map))
			default:
				if fv.Kind() == reflect.Struct {
					walk(fv)
				} else if fv.Kind() == reflect.Pointer && !fv.IsNil() && fv.Elem().Kind() == reflect.Struct {
					walk(fv)
				}
			}
		}
	}
	walk(reflect.ValueOf(objs))
}

// fieldObjectName 取字段的 BPF 对象名（`ebpf` tag 优先）。
func fieldObjectName(ft reflect.StructField) string {
	if tag := ft.Tag.Get("ebpf"); tag != "" {
		return tag
	}
	return ft.Name
}
