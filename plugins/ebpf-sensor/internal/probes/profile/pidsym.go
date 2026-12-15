package profile

// pidsym — 全机采样（-profile-pid=-1 / cgroup）按 PID 的用户态符号化缓存
// （manage-agent#84）。
//
// 全机采样涉及任意进程：按 PERF_SAMPLE_TID 的 pid（tgid）分组，对每个命中
// 进程按需构建 /proc/<pid>/maps + ELF 符号表（复用 usersym.go /
// debuginfo.go 的既有单进程解析路径），LRU 有界（默认 256 进程，负缓存也占
// 一条，防同一进程反复 IO）：
//   - 命中进程被删/无权限/strip 且 debuginfo 未命中 → 该进程表为 nil 或空，
//     用户态帧回退 raw-address（十六进制），symbolization 如实标
//     `per-pid-elf-symtab+raw-address` 或 `raw-address`，绝不伪造符号；
//   - 进程数有界：超限淘汰最久未用表，内存有界（#84 开关设计）。

import (
	"container/list"
	"fmt"
	"sort"
	"sync"
)

// maxPIDSymTables 是并发符号化进程表的 LRU 上界（#84 定案：256 进程）。
const maxPIDSymTables = 256

type pidSymEntry struct {
	pid   uint32
	table *userSymTable
	err   string
}

// pidSymCache 是 PID → 用户态符号表的 LRU 缓存（并发安全；collect goroutine
// 串行访问为主，锁同时保证 emit 读取统计与 fold 更新计数不竞争）。
type pidSymCache struct {
	mu      sync.Mutex
	limit   int
	opts    debuginfoOptions
	load    func(pid int, opts debuginfoOptions) (*userSymTable, error)
	ll      *list.List
	entries map[uint32]*list.Element

	hits           uint64
	misses         uint64
	evictions      uint64
	loadErrors     uint64
	lastError      string
	resolvedFrames uint64
	rawFrames      uint64
}

func newPIDSymCache(limit int, opts debuginfoOptions) *pidSymCache {
	return newPIDSymCacheWith(limit, opts, loadUserSymTable)
}

func newPIDSymCacheWith(limit int, opts debuginfoOptions, load func(int, debuginfoOptions) (*userSymTable, error)) *pidSymCache {
	if limit <= 0 {
		limit = maxPIDSymTables
	}
	if load == nil {
		load = loadUserSymTable
	}
	return &pidSymCache{
		limit:   limit,
		opts:    opts.normalized(),
		load:    load,
		ll:      list.New(),
		entries: make(map[uint32]*list.Element),
	}
}

// get 返回 pid 的符号表（命中/加载成功）；加载失败或无映射返回 nil（调用方
// 回退 raw-address）。负结果同样缓存，避免同一失败进程反复触发 /proc + ELF IO。
func (c *pidSymCache) get(pid uint32) *userSymTable {
	if c == nil {
		return nil
	}
	if pid == 0 {
		// 内核线程/空闲任务（PID 0）没有 /proc/0/maps；不占缓存也不计未命中。
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[pid]; ok {
		c.ll.MoveToFront(elem)
		c.hits++
		return elem.Value.(*pidSymEntry).table
	}
	c.misses++
	entry := &pidSymEntry{pid: pid}
	tbl, err := c.load(int(pid), c.opts)
	if err != nil {
		entry.err = err.Error()
		c.loadErrors++
		c.lastError = entry.err
	} else if tbl == nil {
		entry.err = "loadUserSymTable returned nil table"
		c.loadErrors++
		c.lastError = entry.err
	} else {
		entry.table = tbl
	}
	elem := c.ll.PushFront(entry)
	c.entries[pid] = elem
	for c.ll.Len() > c.limit {
		back := c.ll.Back()
		if back == nil {
			break
		}
		ev := back.Value.(*pidSymEntry)
		delete(c.entries, ev.pid)
		c.ll.Remove(back)
		c.evictions++
	}
	return entry.table
}

func (c *pidSymCache) noteUserFrame(resolved bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if resolved {
		c.resolvedFrames++
	} else {
		c.rawFrames++
	}
	c.mu.Unlock()
}

// symbolizationLabel 是 profile.artifact 的 symbolization 字段（全机/多进程
// 模式）。已在表中说明：没有任何可符号化进程 → raw-address；有符号化进程
// 但存在失败/被 strip 的进程或 raw 回退帧 → 附 +raw-address，绝不冒充全量。
func (c *pidSymCache) symbolizationLabel() string {
	if c == nil {
		return "kernel=kallsyms, user=raw-address"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var hasSym, hasDI, hasRaw bool
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		if e.table == nil || len(e.table.files) == 0 {
			hasRaw = true
			continue
		}
		symFiles := len(e.table.files) - len(e.table.debuginfoSources)
		if symFiles > 0 {
			hasSym = true
		}
		if len(e.table.debuginfoSources) > 0 {
			hasDI = true
		}
	}
	if c.rawFrames > 0 {
		hasRaw = true
	}
	if !hasSym && !hasDI {
		return "kernel=kallsyms, user=raw-address"
	}
	base := "user=per-pid-elf-symtab"
	switch {
	case hasSym && hasDI:
		base = "user=per-pid-elf-symtab+debuginfo"
	case !hasSym && hasDI:
		base = "user=per-pid-debuginfo"
	}
	if hasRaw {
		base += "+raw-address"
	}
	return "kernel=kallsyms, " + base
}

// stats 是 profile.artifact / profile.pprof 的 user_symbolization 字段：
// 如实上报缓存上界、命中/未命中/淘汰、成功/失败进程数与 raw 回退帧数。
func (c *pidSymCache) stats() map[string]any {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var symbolizedPIDs, rawPIDs, failedPIDs int
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		switch {
		case e.table == nil:
			failedPIDs++
		case len(e.table.files) == 0:
			rawPIDs++
		default:
			symbolizedPIDs++
		}
	}
	out := map[string]any{
		"cache_limit":          c.limit,
		"entries":              len(c.entries),
		"hits":                 c.hits,
		"misses":               c.misses,
		"evictions":            c.evictions,
		"load_errors":          c.loadErrors,
		"symbolized_pids":      symbolizedPIDs,
		"raw_fallback_pids":    rawPIDs,
		"failed_pids":          failedPIDs,
		"resolved_user_frames": c.resolvedFrames,
		"raw_user_frames":      c.rawFrames,
	}
	if c.lastError != "" {
		out["last_error"] = c.lastError
	}
	return out
}

func (c *pidSymCache) BuildIDList() []map[string]any {
	if c == nil {
		return []map[string]any{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	paths := make([]string, 0)
	byPath := map[string]string{}
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		if e.table == nil {
			continue
		}
		for p, id := range e.table.buildIDs {
			key := p + "\x00" + id
			if seen[key] {
				continue
			}
			seen[key] = true
			if _, ok := byPath[p]; !ok {
				paths = append(paths, p)
			}
			byPath[p] = id
		}
	}
	sort.Strings(paths)
	out := make([]map[string]any, 0, len(paths))
	for _, p := range paths {
		out = append(out, map[string]any{"path": p, "build_id": byPath[p]})
	}
	return out
}

func (c *pidSymCache) BuildIDQuality() (string, string) {
	if c == nil {
		return "unsupported", "user mappings not loaded (whole-machine sampling or /proc/<pid>/maps unreadable)"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	loaded := 0
	withID := 0
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		if e.table == nil {
			continue
		}
		loaded++
		if len(e.table.buildIDs) > 0 {
			withID++
		}
	}
	if loaded == 0 {
		return "unsupported", "user mappings not loaded (whole-machine sampling: no process maps loaded yet)"
	}
	if withID == 0 {
		return "unsupported", "no .note.gnu.build-id in mapped ELFs"
	}
	return "valid", ""
}

func (c *pidSymCache) DebuginfoSources() []map[string]any {
	if c == nil {
		return []map[string]any{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]bool{}
	keys := make([]string, 0)
	byKey := map[string]map[string]any{}
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		if e.table == nil {
			continue
		}
		for p, src := range e.table.debuginfoSources {
			bid := e.table.buildIDs[p]
			key := p + "\x00" + bid + "\x00" + src
			if seen[key] {
				continue
			}
			seen[key] = true
			keys = append(keys, key)
			byKey[key] = map[string]any{"path": p, "build_id": bid, "source": src}
		}
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

func (c *pidSymCache) DebuginfoQuality() (string, string) {
	if c == nil {
		return "unsupported", "user mappings not loaded (whole-machine sampling or /proc/<pid>/maps unreadable)"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	loaded := 0
	var needed, resolved, misses int
	lastMiss := ""
	diEnabled := c.opts.debuginfod
	for _, elem := range c.entries {
		e := elem.Value.(*pidSymEntry)
		if e.table == nil {
			continue
		}
		loaded++
		o := e.table.debuginfo
		needed += o.needed
		resolved += o.resolved
		misses += o.misses
		if o.lastMiss != "" {
			lastMiss = o.lastMiss
		}
		if o.debuginfodEnabled {
			diEnabled = true
		}
	}
	if loaded == 0 {
		return "unsupported", "user mappings not loaded (whole-machine sampling: no process maps loaded yet)"
	}
	if needed == 0 || misses == 0 {
		return "valid", ""
	}
	diState := "disabled"
	if diEnabled {
		diState = "enabled"
	}
	return "unsupported", fmt.Sprintf(
		"per-pid symbolization: %d/%d stripped files unresolved by debuginfo (%d resolved; last miss: %s; debuginfod %s)",
		misses, needed, resolved, lastMiss, diState)
}
