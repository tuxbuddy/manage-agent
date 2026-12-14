package matcher

import (
	"strings"
	"testing"
)

// TestFilter_EmptyAllowsAll 两个列表都为空（或 nil 过滤器）时全放行，
// 保证既有采集器在未配置过滤时行为不变。
func TestFilter_EmptyAllowsAll(t *testing.T) {
	f, err := New(nil, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	for _, name := range []string{"cpu_usage", "nr_free_pages", ""} {
		if !f.Allow(name) {
			t.Errorf("empty filter should allow %q", name)
		}
	}
	var nilFilter *Filter
	if !nilFilter.Allow("anything") {
		t.Errorf("nil filter should allow everything")
	}
}

// TestFilter_IncludeOnly 白名单模式：只放行命中 included 的名字。
func TestFilter_IncludeOnly(t *testing.T) {
	f, err := New([]string{`^nr_free_pages$`, `^pgfault$`}, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if !f.Allow("nr_free_pages") || !f.Allow("pgfault") {
		t.Errorf("included names should pass")
	}
	if f.Allow("nr_dirty") {
		t.Errorf("name not in include list should be rejected")
	}
}

// TestFilter_ExcludeOnly 黑名单模式：只拒绝命中 excluded 的名字。
func TestFilter_ExcludeOnly(t *testing.T) {
	f, err := New(nil, []string{`^guest_`})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if !f.Allow("user_usage") {
		t.Errorf("non-excluded name should pass")
	}
	if f.Allow("guest_usage") || f.Allow("guest_nice_usage") {
		t.Errorf("excluded names should be rejected")
	}
}

// TestFilter_ExcludeWinsOverInclude 同时配置时 excluded 优先：
// 即使命中白名单，只要命中黑名单即拒绝（黑名单兜底裁剪）。
func TestFilter_ExcludeWinsOverInclude(t *testing.T) {
	f, err := New([]string{`.*usage`}, []string{`^guest_`})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if !f.Allow("user_usage") {
		t.Errorf("included and not excluded should pass")
	}
	if f.Allow("guest_usage") {
		t.Errorf("exclude must win over include: guest_usage should be rejected")
	}
}

// TestFilter_SubstringMatch 正则按子串语义匹配（未锚定即包含匹配），
// 与华佗字段过滤器一致，便于 `TcpExt_` 这类前缀裁剪。
func TestFilter_SubstringMatch(t *testing.T) {
	f, err := New([]string{`TcpExt_`}, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if !f.Allow("TcpExt_ListenOverflows") {
		t.Errorf("prefix pattern should match")
	}
	if f.Allow("Tcp_ActiveOpens") {
		t.Errorf("non-matching name should be rejected")
	}
}

// TestFilter_InvalidPattern 非法正则在构建期报错，不进入采集期。
func TestFilter_InvalidPattern(t *testing.T) {
	if _, err := New([]string{"["}, nil); err == nil {
		t.Errorf("invalid include pattern should error")
	}
	if _, err := New(nil, []string{"("}); err == nil {
		t.Errorf("invalid exclude pattern should error")
	}
}

// TestFilterSpec_Build 空配置 Build 返回 nil 过滤器；非空返回可用过滤器。
func TestFilterSpec_Build(t *testing.T) {
	var empty FilterSpec
	f, err := empty.Build()
	if err != nil || f != nil {
		t.Errorf("empty spec should build nil filter, got %v, %v", f, err)
	}
	spec := FilterSpec{Included: []string{`^a$`}}
	f, err = spec.Build()
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	if !f.Allow("a") || f.Allow("b") {
		t.Errorf("built filter semantics wrong")
	}
}

// TestSpecCache 缓存按采集器名返回过滤器，未配置的采集器返回 nil，
// 编译失败走 OnError 回调且 fail-open（返回 nil 不阻塞采集）。
func TestSpecCache(t *testing.T) {
	var errs []string
	c := NewSpecCache(map[string]FilterSpec{
		"vmstat":   {Included: []string{`^nr_`}},
		"bad_task": {Included: []string{"["}},
	}, func(collector string, err error) {
		errs = append(errs, collector+": "+err.Error())
	})

	if f := c.For("vmstat"); f == nil || !f.Allow("nr_free_pages") || f.Allow("pgfault") {
		t.Errorf("vmstat filter wrong")
	}
	if f := c.For("no_such_task"); f != nil {
		t.Errorf("unconfigured collector should get nil filter")
	}
	if f := c.For("bad_task"); f != nil {
		t.Errorf("invalid pattern should fail open to nil filter")
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "bad_task") {
		t.Errorf("OnError should fire once for bad_task, got %v", errs)
	}
	// 二次查询命中缓存，不再重复编译/回调。
	if f := c.For("bad_task"); f != nil {
		t.Errorf("cached fail-open should stay nil")
	}
	if len(errs) != 1 {
		t.Errorf("OnError should not fire again on cache hit, got %v", errs)
	}
}
