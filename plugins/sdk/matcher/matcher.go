// Package matcher 提供采集字段/指标名的 include/exclude 正则过滤器
// （manage-agent#76 采集面制度性基建）。
//
// 语义对齐华佗 internal/matcher 的 inclusionMatcher：
//
//   - included 非空时，名字必须命中至少一条 included 才放行（白名单模式，
//     默认「少而精」的精简集由各采集器在代码里给出，配置可覆盖）；
//   - 命中任一条 excluded 一律拒绝——excluded 优先于 included（黑名单兜底，
//     便于在白名单之上再裁掉个别字段）；
//   - 两个列表都为空（或过滤器为 nil）时全放行，既有采集器行为不变。
//
// 过滤器随 plugins/sdk 版本化，插件生态共用同一套字段裁剪纪律，
// 控制 procfs 动态字段集扩张带来的指标基数。
package matcher

import (
	"fmt"
	"regexp"
	"sync"
)

// Filter 是编译后的 include/exclude 正则过滤器；零值（nil 指针）表示全放行。
type Filter struct {
	include []*regexp.Regexp
	exclude []*regexp.Regexp
}

// FilterSpec 是过滤器的配置形态（YAML/JSON 反序列化用），
// included/excluded 均为正则字符串列表。
type FilterSpec struct {
	Included []string `yaml:"included" json:"included,omitempty"`
	Excluded []string `yaml:"excluded" json:"excluded,omitempty"`
}

// New 编译 include/exclude 正则并返回过滤器。空串模式会被跳过；
// 任一模式非法即返回错误（配置期失败，不把坏正则带到采集期）。
func New(include, exclude []string) (*Filter, error) {
	f := &Filter{}
	for _, pat := range include {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid include pattern %q: %w", pat, err)
		}
		f.include = append(f.include, re)
	}
	for _, pat := range exclude {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude pattern %q: %w", pat, err)
		}
		f.exclude = append(f.exclude, re)
	}
	return f, nil
}

// Build 从配置形态构建过滤器；两个列表都为空时返回 nil（等价全放行，
// 调用方无需为「未配置」分支做特殊处理）。
func (s FilterSpec) Build() (*Filter, error) {
	if len(s.Included) == 0 && len(s.Excluded) == 0 {
		return nil, nil
	}
	return New(s.Included, s.Excluded)
}

// Allow 判断 name 是否放行：
//
//  1. included 非空且未命中任何一条 → 拒绝；
//  2. 命中任一 excluded → 拒绝（excluded 优先于 included）；
//  3. 其余放行。nil 过滤器等价于全放行。
func (f *Filter) Allow(name string) bool {
	if f == nil {
		return true
	}
	if len(f.include) > 0 && !hitAny(f.include, name) {
		return false
	}
	if hitAny(f.exclude, name) {
		return false
	}
	return true
}

// hitAny 返回 name 是否命中任一正则（无模式时恒为 false）。
func hitAny(res []*regexp.Regexp, name string) bool {
	for _, re := range res {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// SpecCache 是按采集器名缓存已编译过滤器的小工具：配置不变时每个采集器
// 只编译一次，且把「配置名 → 过滤器」的映射收敛在一个结构里。
type SpecCache struct {
	mu    sync.Mutex
	specs map[string]FilterSpec
	cache map[string]*Filter
	// OnError 是编译失败时的回调（如打印日志）；nil 时静默跳过该采集器的
	// 过滤器（fail-open：坏配置不应让整个采集面停摆）。
	OnError func(collector string, err error)
}

// NewSpecCache 用「采集器名 → 过滤器配置」构造缓存；specs 为 nil 时等价空配置。
func NewSpecCache(specs map[string]FilterSpec, onErr func(string, error)) *SpecCache {
	if specs == nil {
		specs = map[string]FilterSpec{}
	}
	return &SpecCache{specs: specs, cache: map[string]*Filter{}, OnError: onErr}
}

// For 返回 collector 对应的过滤器（nil 表示未配置/全放行）。
// 编译失败时调用 OnError 并返回 nil（fail-open，该轮不裁剪）。
func (c *SpecCache) For(collector string) *Filter {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.cache[collector]; ok {
		return f
	}
	spec, ok := c.specs[collector]
	if !ok {
		c.cache[collector] = nil
		return nil
	}
	f, err := spec.Build()
	if err != nil {
		if c.OnError != nil {
			c.OnError(collector, err)
		}
		c.cache[collector] = nil
		return nil
	}
	c.cache[collector] = f
	return f
}
