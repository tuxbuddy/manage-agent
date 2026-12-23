package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"

	ekitconfig "github.com/oekit/core/config"
	"github.com/oekit/pkg/encoding"
	"github.com/tuxbuddy/manage-agent/internal/protect"
	"gopkg.in/yaml.v3"
)

// ApplyStatus 是配置下发的结果分类。控制面据此判断「是否已生效」，
// 而不是只看「下发动作是否成功」。
type ApplyStatus string

const (
	// ApplyStatusApplied：变更全部已热生效，无需重启。
	ApplyStatusApplied ApplyStatus = "APPLIED"
	// ApplyStatusPendingRestart：部分变更只能重启后生效，
	// PendingRestartFields 列出具体字段。
	ApplyStatusPendingRestart ApplyStatus = "PENDING_RESTART"
	// ApplyStatusRejected：新配置被拒绝，运行态与磁盘都保持原样。
	ApplyStatusRejected ApplyStatus = "REJECTED"
)

// RejectKind 说明拒绝的原因类别，供调用方映射到稳定的错误码。
const (
	// RejectKindParse：配置本身解析不过（语法/类型错误）。
	RejectKindParse = "parse"
	// RejectKindApply：配置能解析，但某个热生效动作失败。
	RejectKindApply = "apply"
	// RejectKindPersist：配置能解析且已应用，但落盘失败（已回滚）。
	RejectKindPersist = "persist"
)

// ApplyResult 是一次配置下发的结构化结果。回执里以 JSON 形态放进
// CmdAckPayload.result，字段稳定可被控制面直接消费。
type ApplyResult struct {
	// Status 取值 APPLIED / PENDING_RESTART / REJECTED。
	Status ApplyStatus `json:"status"`
	// Version 是本次生效配置的版本号（规范化哈希）。
	Version string `json:"version"`
	// AppliedFields 是已经热生效的字段路径。
	AppliedFields []string `json:"applied_fields,omitempty"`
	// PendingRestartFields 是需要重启才能生效的字段路径。
	PendingRestartFields []string `json:"pending_restart_fields,omitempty"`
	// Reason 仅在 REJECTED 时有值，说明为什么被拒。
	Reason string `json:"reason,omitempty"`
	// RejectKind 仅在 REJECTED 时有值（parse / apply / persist）。
	RejectKind string `json:"reject_kind,omitempty"`
	// Unchanged 表示本次下发与当前生效配置等价（幂等重放）。
	Unchanged bool `json:"unchanged,omitempty"`
}

// HotApplier 是某个可热生效字段的应用动作。
//
// 返回 error 表示该字段应用失败：整次下发按 REJECTED 处理，并回滚已经
// 应用过的字段，保证运行态不留半套配置。
type HotApplier func(newCfg, oldCfg *Config) error

// Applier 把「下发的配置」变成「真正生效的运行态」。
//
// 职责边界：
//   - 解析并校验新配置（解析不过直接拒绝，不碰磁盘与运行态）；
//   - 比对新旧配置，算出哪些字段变了；
//   - 对登记过的热生效字段执行热应用，其余字段归入「待重启」清单；
//   - 把新配置原子落盘（供下次重启采纳）；
//   - 维护当前生效版本号，供心跳上报，控制面据此发现漂移。
//
// 线程安全：Apply 与 Version 可并发调用。
type Applier struct {
	mu      sync.Mutex
	path    string
	current *Config
	version string
	last    ApplyResult
	hot     map[string]HotApplier
}

// NewApplier 构造一个 Applier。current 是启动时生效的配置，
// path 是配置文件路径（Apply 时原子写回这里）。
func NewApplier(path string, current *Config) *Applier {
	a := &Applier{
		path:    path,
		current: current,
		hot:     map[string]HotApplier{},
	}
	a.version = CanonicalVersion(current)
	a.last = ApplyResult{Status: ApplyStatusApplied, Version: a.version}
	return a
}

// RegisterHot 登记一个可热生效字段。字段路径用 yaml 标签展开，
// 例如 log.level / heartbeat_interval_sec / taskrunner.workdir_ttl_sec。
//
// 未登记的字段一律视为「需要重启才生效」，这是安全默认值：宁可让控制面
// 看到 PENDING_RESTART，也不要谎称已生效。
func (a *Applier) RegisterHot(field string, fn HotApplier) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if fn == nil {
		return
	}
	a.hot[field] = fn
}

// Version 返回当前生效配置的版本号。
func (a *Applier) Version() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.version
}

// LastResult 返回最近一次下发的结果。
func (a *Applier) LastResult() ApplyResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last
}

// Materialize 把当前内存生效态序列化为配置文件字节（canonical YAML）。
//
// 用途：声明式对账的磁盘漂移恢复（manage-agent#28）——磁盘被本地篡改 /
// 部分写入时，节点从内存生效态恢复磁盘。序列化走 Parse → CanonicalVersion
// 的同一形态，恢复后的磁盘版本号与 a.Version() 一致。
func (a *Applier) Materialize() ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil {
		return nil, fmt.Errorf("no applied config")
	}
	raw, err := yaml.Marshal(a.current)
	if err != nil {
		return nil, fmt.Errorf("marshal applied config: %w", err)
	}
	return raw, nil
}

// Apply 处理一次配置下发，返回结构化结果。
//
// 顺序刻意是「先热生效、后落盘」：
//   - 热生效失败 → 回滚已应用的字段，运行态与磁盘都没被动过；
//   - 落盘失败 → 同样回滚，保证 REJECTED 不会留下「磁盘是新配置、
//     运行态是旧配置」的漂移。
//
// 注意：整个过程持有互斥锁；热生效回调里不要再回调本 Applier（会死锁）。
func (a *Applier) Apply(raw []byte) ApplyResult {
	a.mu.Lock()
	defer a.mu.Unlock()

	newCfg, err := Parse(raw)
	if err != nil {
		return ApplyResult{
			Status:     ApplyStatusRejected,
			Version:    a.version,
			Reason:     err.Error(),
			RejectKind: RejectKindParse,
		}
	}

	version := CanonicalVersion(newCfg)
	if version == a.version {
		// 幂等：同一份配置重复下发不产生任何副作用，也不会制造额外重启。
		res := a.last
		res.Version = version
		res.Unchanged = true
		return res
	}

	changed := ChangedFields(a.current, newCfg)
	applied := make([]string, 0, len(changed))
	pending := make([]string, 0, len(changed))
	for _, f := range changed {
		if _, ok := a.hot[f]; ok {
			applied = append(applied, f)
		} else {
			pending = append(pending, f)
		}
	}
	sort.Strings(applied)
	sort.Strings(pending)

	done := make([]string, 0, len(applied))
	for _, f := range applied {
		if err := a.hot[f](newCfg, a.current); err != nil {
			a.rollback(done, a.current)
			return ApplyResult{
				Status:     ApplyStatusRejected,
				Version:    a.version,
				Reason:     fmt.Sprintf("apply %s: %v", f, err),
				RejectKind: RejectKindApply,
			}
		}
		done = append(done, f)
	}

	if err := a.persist(raw); err != nil {
		a.rollback(done, a.current)
		return ApplyResult{
			Status:     ApplyStatusRejected,
			Version:    a.version,
			Reason:     "persist: " + err.Error(),
			RejectKind: RejectKindPersist,
		}
	}

	a.current = newCfg
	a.version = version
	status := ApplyStatusApplied
	if len(pending) > 0 {
		status = ApplyStatusPendingRestart
	}
	a.last = ApplyResult{
		Status:               status,
		Version:              version,
		AppliedFields:        applied,
		PendingRestartFields: pending,
	}
	return a.last
}

// rollback 把已热应用的字段恢复到旧值（逆序回滚）。
func (a *Applier) rollback(applied []string, oldCfg *Config) {
	for i := len(applied) - 1; i >= 0; i-- {
		f := applied[i]
		fn, ok := a.hot[f]
		if !ok {
			continue
		}
		if err := fn(oldCfg, a.current); err != nil {
			// 回滚失败只能记录：此时运行态可能处于半新半旧状态，
			// 但对外仍然是 REJECTED，控制面能看到失败。
			continue
		}
	}
}

// persist 原子落盘：先写 <path>.tmp，再 rename，避免崩溃半写。
//
// 没有配置路径时直接报错：无法落盘就不能宣称「已生效」——否则重启后配置
// 会被悄悄退回旧值，而回执却说一切正常。
func (a *Applier) persist(raw []byte) error {
	if a.path == "" {
		return fmt.Errorf("no config path configured")
	}
	// gateway 模式下配置文件所在的安装目录被 chattr +i 锁住（protect.Protect），
	// 落盘必须走可写窗口；普通目录（HTTP 模式、测试）上窗口是纯 no-op。
	return protect.WithWriteWindow(filepath.Dir(a.path), nil, func() error {
		tmp := a.path + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return fmt.Errorf("write tmp: %w", err)
		}
		if err := os.Rename(tmp, a.path); err != nil {
			_ = os.Remove(tmp) // best-effort 清理
			return fmt.Errorf("rename: %w", err)
		}
		return nil
	})
}

// CanonicalVersion 是配置的规范化版本号。
//
// 用「解析后的配置」的规范化 JSON 求 sha256，而不是原始字节：注释、缩进、
// 空行、键序的差异都不应该让版本变——否则控制面会看到版本漂移，而运行时
// 其实什么都没变。
func CanonicalVersion(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	return encoding.Sha256Hex(raw)[:16]
}

// ChangedFields 返回新旧配置之间发生变化的字段路径（按 yaml 标签展开，
// 例如 cgroup.cpu_percent、log.level、taskrunner.workdir_ttl_sec）。
//
// 反射遍历保证新增配置项默认落在「待重启」一侧：没显式登记热生效的字段
// 永远不会被悄悄当成已生效。
func ChangedFields(oldCfg, newCfg *Config) []string {
	if oldCfg == nil || newCfg == nil {
		return nil
	}
	var out []string
	diffStruct("", reflect.ValueOf(oldCfg).Elem(), reflect.ValueOf(newCfg).Elem(), &out)
	sort.Strings(out)
	return out
}

// diffStruct 递归比较两个结构体值，收集发生变化的叶子字段路径。
func diffStruct(prefix string, oldV, newV reflect.Value, out *[]string) {
	t := oldV.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" {
			continue // 非导出字段
		}
		name := yamlFieldName(f)
		if name == "" {
			continue
		}
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}
		ov, nv := oldV.Field(i), newV.Field(i)
		if ov.Kind() == reflect.Struct && nv.Kind() == reflect.Struct {
			diffStruct(path, ov, nv, out)
			continue
		}
		if !reflect.DeepEqual(deref(ov), deref(nv)) {
			*out = append(*out, path)
		}
	}
}

// deref 解引用指针（nil 指针归一为 nil 接口），让 nil 与空值可比较。
func deref(v reflect.Value) any {
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		return v.Elem().Interface()
	}
	if !v.IsValid() {
		return nil
	}
	return v.Interface()
}

// yamlFieldName 取字段的 yaml 标签名；没有标签时用字段名的小写形式。
func yamlFieldName(f reflect.StructField) string {
	tag := f.Tag.Get("yaml")
	if tag == "" {
		return strings.ToLower(f.Name)
	}
	name := tag
	if idx := strings.Index(tag, ","); idx >= 0 {
		name = tag[:idx]
	}
	if name == "-" {
		return ""
	}
	if name == "" {
		return strings.ToLower(f.Name)
	}
	return name
}

// Parse 解析配置内容（不落盘）。
//
// 走 oekit 的统一解码线：预填 DefaultConfig() 后展开 ${VAR} 占位符再
// YAML 覆盖（默认值 + YAML 覆盖语义保持不变）。oekit 对解析错误已带
// "parse config: " 前缀，直接透传即可保持错误文案兼容；env 展开拒载
// 等其它错误补上同名前缀。
//
// 刻意不启用 config.WithStrict()：仓库刚清理过 gateway_addrs / large_data /
// collector / pending_queue 等旧字段，存量节点与旧控制面下发的配置里仍可能
// 带着这些键；严格模式会把它们当未知键拒载，导致升级后启动/热更新失败。
func Parse(data []byte) (*Config, error) {
	cfg := DefaultConfig()
	if err := ekitconfig.Unmarshal(data, cfg); err != nil {
		// oekit 对 YAML 解析/严格模式错误已带 "parse config: " 前缀，
		// 直接透传即可与历史文案逐字一致；env 展开拒载等其它错误补前缀。
		if errors.Is(err, ekitconfig.ErrParse) {
			return nil, err
		}
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}
