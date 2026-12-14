package profile

// Build ID → debuginfo 符号化解析链测试（TuxBuddy epic#15 验收②：
// strip 二进制（有 Build ID）符号化正确）。
//
// 沿用 #62 的 strip 夹具（writeELFFixtureOpts{strip:true, buildID}）：
// 映射指向无 .symtab 的二进制，符号只能从外部 debuginfo 取——断言帧名是
// 函数名而非 0x 地址；debuginfo 缺失时走 raw-address + debuginfo_quality
// 降级路径，绝不伪造符号。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
)

// stripFixture 是 strip 后只剩 Build ID 的映射二进制（#62 夹具）。
func stripFixture(t *testing.T) string {
	t.Helper()
	return writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID(), strip: true})
}

// debugFixture 是带 .symtab + 同一 Build ID 的「外部 debuginfo」ELF。
func debugFixture(t *testing.T) string {
	t.Helper()
	return writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID()})
}

// installDebuginfo 把 debugFixture 复制进 root 的 .build-id/xx/yyyy.debug 布局。
func installDebuginfo(t *testing.T, root string) string {
	t.Helper()
	src := debugFixture(t)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("读 debug fixture: %v", err)
	}
	dst := filepath.Join(root, ".build-id", fixtureBuildIDHex[:2], fixtureBuildIDHex[2:]+".debug")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("建 .build-id 目录: %v", err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatalf("写 debuginfo: %v", err)
	}
	return dst
}

// injectStripMaps 注入 /proc/<pid>/maps fixture（指向 strip 二进制，
// 映射文件偏移 0x200 = .text 起点），返回映射起始地址。
func injectStripMaps(t *testing.T, stripPath string) uint64 {
	t.Helper()
	const mapStart = 0x7f0000000000
	line := fmt.Sprintf("%x-%x r-xp 00000200 00:00 0 %s\n", mapStart, mapStart+0x1000, stripPath)
	orig := readProcMaps
	t.Cleanup(func() { readProcMaps = orig })
	readProcMaps = func(pid int) ([]byte, error) { return []byte(line), nil }
	return mapStart
}

// ---- 本地 debuginfo ----

// TestDebuginfoLocalSymbolizesStripBinary 端到端：strip 二进制 + Build ID →
// 本地 .build-id 布局命中 → 用户态帧解析为函数名（非 0x 地址）。
func TestDebuginfoLocalSymbolizesStripBinary(t *testing.T) {
	stripPath := stripFixture(t)
	root := t.TempDir()
	installDebuginfo(t, root)
	mapStart := injectStripMaps(t, stripPath)

	tbl, err := loadUserSymTable(1, debuginfoOptions{dirs: []string{root}})
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	cases := []struct {
		pc   uint64
		want string
	}{
		{mapStart + 0x10, "foo"},
		{mapStart + 0x14, "foo+0x4"},
		{mapStart + 0x40, "bar"},
		{mapStart + 0x90, "qux"},
	}
	for _, c := range cases {
		got, ok := tbl.Resolve(c.pc)
		if !ok || got != c.want {
			t.Errorf("Resolve(0x%x) = (%q, %v), want (%q, true)", c.pc, got, ok, c.want)
		}
	}
	// 标注与来源：user=debuginfo + 本地来源清单。
	if got := tbl.symbolizationLabel(); got != "kernel=kallsyms, user=debuginfo" {
		t.Fatalf("symbolization = %q, want user=debuginfo", got)
	}
	srcs := tbl.DebuginfoSources()
	if len(srcs) != 1 || srcs[0]["path"] != stripPath ||
		srcs[0]["build_id"] != fixtureBuildIDHex || srcs[0]["source"] != "local:"+root {
		t.Fatalf("debuginfo_sources = %v", srcs)
	}
	if q, reason := tbl.DebuginfoQuality(); q != features.QualityValid || reason != "" {
		t.Fatalf("DebuginfoQuality = (%q, %q), want valid", q, reason)
	}
	// #62 关联键语义不受影响。
	if q, _ := tbl.BuildIDQuality(); q != features.QualityValid {
		t.Fatalf("BuildIDQuality = %q, want valid", q)
	}
}

// TestFoldChainStripDebuginfo 火焰图端到端：foldChain 的用户态帧是函数名，
// 不是 raw-address（验收②判据）。
func TestFoldChainStripDebuginfo(t *testing.T) {
	stripPath := stripFixture(t)
	root := t.TempDir()
	installDebuginfo(t, root)
	mapStart := injectStripMaps(t, stripPath)

	tbl, err := loadUserSymTable(1, debuginfoOptions{dirs: []string{root}})
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), usersyms: tbl}
	got := p.foldChain([]uint64{mapStart + 0x14, 0xffff800008100040})
	want := "foo+0x4;ip_rcv+0x40"
	if got != want {
		t.Fatalf("foldChain = %q, want %q", got, want)
	}
	if strings.Contains(strings.Split(got, ";")[0], "0x7f") {
		t.Fatalf("用户态帧仍是 raw-address: %q", got)
	}
}

// TestDebuginfoMissingDegrades debuginfo 缺失（本地未命中 + debuginfod 关闭）
// → 保持 raw-address 回退，debuginfo_quality 显式 unsupported + 原因，
// build_id_quality 语义不变，绝不伪造符号。
func TestDebuginfoMissingDegrades(t *testing.T) {
	stripPath := stripFixture(t)
	emptyRoot := t.TempDir()
	mapStart := injectStripMaps(t, stripPath)

	tbl, err := loadUserSymTable(1, debuginfoOptions{dirs: []string{emptyRoot}})
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	if s, ok := tbl.Resolve(mapStart + 0x10); ok {
		t.Fatalf("debuginfo 缺失时不得伪造符号: %q", s)
	}
	if got := tbl.symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("symbolization = %q, want raw-address", got)
	}
	q, reason := tbl.DebuginfoQuality()
	if q != features.QualityUnsupported {
		t.Fatalf("DebuginfoQuality = %q, want unsupported", q)
	}
	// 原因要能回答「查了几个、为何没查到」。
	for _, want := range []string{"1/1", "debuginfod disabled", "local debuginfo not found"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("debuginfo_reason = %q, want 含 %q", reason, want)
		}
	}
	// #62 关联键照旧 valid（Build ID 在，只是没查到符号）。
	if bq, _ := tbl.BuildIDQuality(); bq != features.QualityValid {
		t.Fatalf("BuildIDQuality = %q, want valid", bq)
	}
	// 火焰图回退 raw-address。
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), usersyms: tbl}
	got := p.foldChain([]uint64{mapStart + 0x10})
	if got != fmt.Sprintf("0x%x", mapStart+0x10) {
		t.Fatalf("foldChain = %q, want raw hex", got)
	}
}

// ---- debuginfod（默认关、显式开启、超时有界） ----

// debuginfodServer 起一个假 debuginfod：GET /buildid/<id>/debuginfo 回
// debugFixture 字节，计数命中。
func debuginfodServer(t *testing.T, body []byte, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/buildid/") ||
			!strings.HasSuffix(r.URL.Path, "/debuginfo") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if body == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestDebuginfodEnabledSymbolizes 显式开启 debuginfod → 拉取并符号化；
// 来源标注 debuginfod:<url>，quality valid。
func TestDebuginfodEnabledSymbolizes(t *testing.T) {
	data, err := os.ReadFile(debugFixture(t))
	if err != nil {
		t.Fatalf("读 debug fixture: %v", err)
	}
	var hits atomic.Int32
	srv := debuginfodServer(t, data, &hits)

	stripPath := stripFixture(t)
	mapStart := injectStripMaps(t, stripPath)
	opts := debuginfoOptions{
		dirs:       []string{t.TempDir()}, // 本地未命中，才轮到 debuginfod
		debuginfod: true,
		baseURL:    srv.URL,
		timeout:    2 * time.Second,
	}
	tbl, err := loadUserSymTable(1, opts)
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	if got, ok := tbl.Resolve(mapStart + 0x40); !ok || got != "bar" {
		t.Fatalf("debuginfod 符号化 = (%q, %v), want bar", got, ok)
	}
	if hits.Load() != 1 {
		t.Fatalf("debuginfod 请求次数 = %d, want 1", hits.Load())
	}
	srcs := tbl.DebuginfoSources()
	if len(srcs) != 1 || srcs[0]["source"] != "debuginfod:"+srv.URL {
		t.Fatalf("debuginfo_sources = %v", srcs)
	}
	if got := tbl.symbolizationLabel(); got != "kernel=kallsyms, user=debuginfo" {
		t.Fatalf("symbolization = %q", got)
	}
	if q, reason := tbl.DebuginfoQuality(); q != features.QualityValid || reason != "" {
		t.Fatalf("DebuginfoQuality = (%q, %q), want valid", q, reason)
	}
}

// TestDebuginfodDisabledZeroOutbound 默认关闭：即使配了 URL 也零外呼
// （离线环境硬要求），quality 降级原因指明 debuginfod disabled。
func TestDebuginfodDisabledZeroOutbound(t *testing.T) {
	data, err := os.ReadFile(debugFixture(t))
	if err != nil {
		t.Fatalf("读 debug fixture: %v", err)
	}
	var hits atomic.Int32
	srv := debuginfodServer(t, data, &hits)

	stripPath := stripFixture(t)
	mapStart := injectStripMaps(t, stripPath)
	opts := debuginfoOptions{
		dirs:       []string{t.TempDir()},
		debuginfod: false, // 默认关
		baseURL:    srv.URL,
	}
	tbl, err := loadUserSymTable(1, opts)
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("debuginfod 关闭时不得外呼: hits=%d", hits.Load())
	}
	if _, ok := tbl.Resolve(mapStart + 0x10); ok {
		t.Fatal("未命中时不得伪造符号")
	}
	q, reason := tbl.DebuginfoQuality()
	if q != features.QualityUnsupported || !strings.Contains(reason, "debuginfod disabled") {
		t.Fatalf("DebuginfoQuality = (%q, %q), want unsupported + disabled 原因", q, reason)
	}
}

// TestDebuginfodTimeoutBounded 单次请求超时有界：慢响应不拖垮建表，
// 超时后如实降级。
func TestDebuginfodTimeoutBounded(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second): // 兜底，防泄漏挂死
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	stripPath := stripFixture(t)
	mapStart := injectStripMaps(t, stripPath)
	opts := debuginfoOptions{
		dirs:       []string{t.TempDir()},
		debuginfod: true,
		baseURL:    srv.URL,
		timeout:    50 * time.Millisecond,
	}
	begin := time.Now()
	tbl, err := loadUserSymTable(1, opts)
	elapsed := time.Since(begin)
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("超时未生效: 建表耗时 %v（timeout=50ms）", elapsed)
	}
	q, reason := tbl.DebuginfoQuality()
	if q != features.QualityUnsupported || !strings.Contains(reason, "debuginfod") {
		t.Fatalf("DebuginfoQuality = (%q, %q), want unsupported + debuginfod 原因", q, reason)
	}
	if _, ok := tbl.Resolve(mapStart + 0x10); ok {
		t.Fatal("超时降级时不得伪造符号")
	}
}

// TestDebuginfodNonELFResponse 非 ELF 响应（如网关错误页）判未命中，
// 不把垃圾当符号文件。
func TestDebuginfodNonELFResponse(t *testing.T) {
	var hits atomic.Int32
	srv := debuginfodServer(t, []byte("<html>gateway error</html>"), &hits)

	stripPath := stripFixture(t)
	injectStripMaps(t, stripPath)
	opts := debuginfoOptions{
		dirs:       []string{t.TempDir()},
		debuginfod: true,
		baseURL:    srv.URL,
		timeout:    time.Second,
	}
	tbl, err := loadUserSymTable(1, opts)
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	q, reason := tbl.DebuginfoQuality()
	if q != features.QualityUnsupported || !strings.Contains(reason, "not an ELF") {
		t.Fatalf("DebuginfoQuality = (%q, %q), want unsupported + not an ELF", q, reason)
	}
}

// TestDebuginfoFlatLayout 目录本身就是 .build-id 目录的直排形态
// （root/xx/yyyy.debug）也要命中。
func TestDebuginfoFlatLayout(t *testing.T) {
	src := debugFixture(t)
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("读 debug fixture: %v", err)
	}
	root := t.TempDir()
	dst := filepath.Join(root, fixtureBuildIDHex[:2], fixtureBuildIDHex[2:]+".debug")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}

	stripPath := stripFixture(t)
	mapStart := injectStripMaps(t, stripPath)
	tbl, err := loadUserSymTable(1, debuginfoOptions{dirs: []string{root}})
	if err != nil {
		t.Fatalf("loadUserSymTable: %v", err)
	}
	if got, ok := tbl.Resolve(mapStart + 0x10); !ok || got != "foo" {
		t.Fatalf("直排布局 Resolve = (%q, %v), want foo", got, ok)
	}
}

// ---- 配置与校验 ----

// TestDebuginfoOptionsNormalized 零值 = 离线安全默认（本地 /usr/lib/debug、
// debuginfod 关闭、5s 超时）；URL 尾斜杠归一。
func TestDebuginfoOptionsNormalized(t *testing.T) {
	z := debuginfoOptions{}.normalized()
	if len(z.dirs) != 1 || z.dirs[0] != "/usr/lib/debug" {
		t.Fatalf("默认 dirs = %v", z.dirs)
	}
	if z.debuginfod {
		t.Fatal("debuginfod 默认必须关闭（离线零外呼）")
	}
	if z.baseURL != DefaultDebuginfodURL {
		t.Fatalf("默认 baseURL = %q", z.baseURL)
	}
	if z.timeout != defaultDebuginfoTimeout {
		t.Fatalf("默认 timeout = %v", z.timeout)
	}
	o := debuginfoOptions{baseURL: "http://mirror:8000/"}.normalized()
	if o.baseURL != "http://mirror:8000" {
		t.Fatalf("尾斜杠未归一: %q", o.baseURL)
	}
}

// TestValidBuildIDHex 形态校验：畸形键不得被拼进路径 / URL。
func TestValidBuildIDHex(t *testing.T) {
	ok := []string{"01020304", "abcdef1234567890"}
	for _, id := range ok {
		if !validBuildIDHex(id) {
			t.Errorf("validBuildIDHex(%q) = false, want true", id)
		}
	}
	bad := []string{
		"",
		"012",              // 太短（切不出目录+文件名）
		"01235",            // 奇数长
		"01234g",           // 非 hex
		"../../etc/passwd", // 路径注入
		"01020304/../x",    // 混入分隔符
	}
	for _, id := range bad {
		if validBuildIDHex(id) {
			t.Errorf("validBuildIDHex(%q) = true, want false", id)
		}
	}
}

// TestSetDebuginfoOptionsSnapshot Probe 构造时快照包级配置；
// SetDebuginfoOptions 覆盖后新建探针生效，旧探针不受影响。
func TestSetDebuginfoOptionsSnapshot(t *testing.T) {
	orig := currentDebuginfo()
	t.Cleanup(func() {
		SetDebuginfoOptions(orig.dirs, orig.debuginfod, orig.baseURL, orig.timeout)
	})

	SetDebuginfoOptions([]string{"/opt/debug"}, true, "http://mirror:8000", time.Second)
	p := New(&recEmitter{}, 0, 99, time.Second, -1, "", "node-1")
	if len(p.debuginfo.dirs) != 1 || p.debuginfo.dirs[0] != "/opt/debug" ||
		!p.debuginfo.debuginfod || p.debuginfo.baseURL != "http://mirror:8000" ||
		p.debuginfo.timeout != time.Second {
		t.Fatalf("Probe.debuginfo 快照 = %+v", p.debuginfo)
	}
}
