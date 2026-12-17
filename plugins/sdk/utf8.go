package sdk

import (
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// sanitizeProtoUTF8 在 protobuf 序列化前把非法 UTF-8 字符串替换为 U+FFFD。
// protobuf 的 string 字段严格要求合法 UTF-8（proto.Marshal 直接报
// "string field contains invalid UTF-8"）；插件采集自 sysfs / kmsg /
// smartctl 等硬件文本时可能遇到非法字节（如某些机型 EDAC/hwmon 标签），
// 导致整轮指标/证据推送失败。统一在 SDK 序列化入口做兜底清洗。
func sanitizeProtoUTF8(msg proto.Message) {
	if msg == nil {
		return
	}
	m := msg.ProtoReflect()
	if !m.IsValid() {
		return
	}
	sanitizeProtoMessageUTF8(m)
}

func toValidUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

type mapEntryFix struct {
	oldKey protoreflect.MapKey
	newKey protoreflect.MapKey
	newVal protoreflect.Value
}

func sanitizeProtoMessageUTF8(m protoreflect.Message) {
	var fixesByField map[protoreflect.FieldDescriptor][]mapEntryFix
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			keyIsString := fd.MapKey().Kind() == protoreflect.StringKind
			valIsString := fd.MapValue().Kind() == protoreflect.StringKind
			if !keyIsString && !valIsString {
				if fd.MapValue().Kind() == protoreflect.MessageKind || fd.MapValue().Kind() == protoreflect.GroupKind {
					v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
						sanitizeProtoMessageUTF8(mv.Message())
						return true
					})
				}
				return true
			}
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				newKey := k
				newVal := mv
				changed := false
				if keyIsString {
					ks := k.String()
					if clean := toValidUTF8(ks); clean != ks {
						newKey = protoreflect.ValueOfString(clean).MapKey()
						changed = true
					}
				}
				if valIsString {
					vs := mv.String()
					if clean := toValidUTF8(vs); clean != vs {
						newVal = protoreflect.ValueOfString(clean)
						changed = true
					}
				}
				if changed {
					if fixesByField == nil {
						fixesByField = make(map[protoreflect.FieldDescriptor][]mapEntryFix)
					}
					fixesByField[fd] = append(fixesByField[fd], mapEntryFix{oldKey: k, newKey: newKey, newVal: newVal})
				}
				return true
			})
		case fd.IsList():
			switch fd.Kind() {
			case protoreflect.StringKind:
				l := v.List()
				for i := 0; i < l.Len(); i++ {
					s := l.Get(i).String()
					if clean := toValidUTF8(s); clean != s {
						l.Set(i, protoreflect.ValueOfString(clean))
					}
				}
			case protoreflect.MessageKind, protoreflect.GroupKind:
				l := v.List()
				for i := 0; i < l.Len(); i++ {
					sanitizeProtoMessageUTF8(l.Get(i).Message())
				}
			}
		case fd.Kind() == protoreflect.StringKind:
			s := v.String()
			if clean := toValidUTF8(s); clean != s {
				m.Set(fd, protoreflect.ValueOfString(clean))
			}
		case fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.GroupKind:
			sanitizeProtoMessageUTF8(v.Message())
		}
		return true
	})
	for fd, fixes := range fixesByField {
		mp := m.Mutable(fd).Map()
		for _, fix := range fixes {
			mp.Clear(fix.oldKey)
			mp.Set(fix.newKey, fix.newVal)
		}
	}
}
