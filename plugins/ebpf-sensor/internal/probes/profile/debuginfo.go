package profile

// debuginfo —— Build ID → 外部符号源解析链（TuxBuddy epic#15 验收②：
// strip 二进制按 Build ID 做 debuginfo 符号化解析）。
//
// 背景：#62 已把 .note.gnu.build-id 解析成 path → build_id 关联键，但 strip
// 后的二进制没有 .symtab，火焰图用户态帧仍回退 raw-address——只做到「关联键
// 正确」。本文件补上「按关联键取符号」这一段，优先级与降级语义：
//
//  1. 本地 debuginfo 搜索路径（默认 /usr/lib/debug，GNU 惯例
//     .build-id/xx/yyyy.debug 布局；也接受目录本身就是 .build-id 目录的
//     xx/yyyy.debug 直排形态）——零外呼，离线环境默认可用；
//  2. debuginfod（HTTP GET <base>/buildid/<id>/debuginfo）——**默认关闭**，
//     需 -profile-debuginfod 显式开启；单次请求超时有界（5s 默认），
//     返回体读取有上限（防异常响应撑爆内存），非 ELF 响应判未命中；
//  3. 都未命中 → 保持现有回退：raw-address + build_id_quality 语义原样，
//     DebuginfoQuality 显式标 unsupported + 原因，绝不伪造符号。
//
// 输出标注：命中的文件在 profile.artifact / profile.pprof 的 symbolization
// 里体现为 user=debuginfo（与 symtab 并存时 user=elf-symtab+debuginfo），
// 另附 debuginfo_quality / debuginfo_reason / debuginfo_sources 如实上报
// 来源与降级原因。

import (
	"bytes"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultDebuginfodURL 是 elfutils 官方 debuginfod 基址（仅在显式开启
	// -profile-debuginfod 后才会访问）。
	DefaultDebuginfodURL = "https://debuginfod.elfutils.org"
	// defaultDebuginfoTimeout 是单次 debuginfod 请求的默认超时上限。
	defaultDebuginfoTimeout = 5 * time.Second
	// debuginfoMaxBytes 是 debuginfod 返回体的读取上限（正常 debuginfo 数十
	// MiB 量级；超限直接判失败，不把异常响应读进内存）。
	debuginfoMaxBytes = 512 << 20
)

// defaultDebuginfoDirs 是本地 debuginfo 搜索根（GNU 惯例 /usr/lib/debug，
// 下含 .build-id/xx/yyyy.debug 布局）。
var defaultDebuginfoDirs = []string{"/usr/lib/debug"}

// debuginfoOptions 是 Build ID → 符号源配置。零值经 normalized 后即离线
// 安全默认：本地 /usr/lib/debug 搜索、debuginfod 关闭。
type debuginfoOptions struct {
	dirs       []string      // 本地搜索根（空 → defaultDebuginfoDirs）
	debuginfod bool          // 显式开启才允许外呼（默认关：离线环境零外呼）
	baseURL    string        // 空 → DefaultDebuginfodURL
	timeout    time.Duration // ≤0 → defaultDebuginfoTimeout
}

// normalized 补齐零值（保持「离线默认」语义：只开本地搜索，不出网）。
func (o debuginfoOptions) normalized() debuginfoOptions {
	if len(o.dirs) == 0 {
		o.dirs = defaultDebuginfoDirs
	}
	if strings.TrimSpace(o.baseURL) == "" {
		o.baseURL = DefaultDebuginfodURL
	}
	if o.timeout <= 0 {
		o.timeout = defaultDebuginfoTimeout
	}
	o.baseURL = strings.TrimRight(o.baseURL, "/")
	return o
}

// debuginfodFetch 抽象 debuginfod HTTP 拉取（测试注入 httptest 假件；
// 生产实现超时有界、状态码非 200 即报错）。
var debuginfodFetch = func(url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// debuginfod 对未知 build id 回 404/502，附带纯文本错误体——
		// 一律判未命中（调用方保留 raw-address，不伪造符号）。
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, debuginfoMaxBytes))
}

// validBuildIDHex 校验 build id 形态（hex、至少 4 字符——本地布局要切出
// 2 字符目录 + 非空文件名）。来源是 hex.EncodeToString，正常必然通过；
// 这里防的是畸形键被拼进文件路径 / URL。
func validBuildIDHex(id string) bool {
	if len(id) < 4 || len(id)%2 != 0 {
		return false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return false
	}
	return true
}

// openBuildID 按 GNU Build ID 打开外部符号源：先本地搜索路径，未命中且
// 显式开启 debuginfod 时再外呼。返回 (f, origin, missReason)：f 非 nil 即
// 命中（调用方负责 Close），f 为 nil 时 missReason 如实描述未命中原因。
func (o debuginfoOptions) openBuildID(id string) (*elf.File, string, string) {
	if !validBuildIDHex(id) {
		return nil, "", "build id not valid hex: " + id
	}
	// 1) 本地 .build-id 布局（零外呼）：root/.build-id/xx/yyyy.debug，
	//    以及 root 本身就是 .build-id 目录时的 xx/yyyy.debug 直排形态。
	sub := filepath.Join(id[:2], id[2:]+".debug")
	for _, root := range o.dirs {
		for _, p := range []string{
			filepath.Join(root, ".build-id", sub),
			filepath.Join(root, sub),
		} {
			if f, err := openELF(p); err == nil {
				return f, "local:" + root, ""
			}
		}
	}
	// 2) debuginfod：默认关，需显式开启（离线环境零外呼）。
	if !o.debuginfod {
		return nil, "", "debuginfod disabled (opt-in via -profile-debuginfod); local debuginfo not found"
	}
	url := o.baseURL + "/buildid/" + id + "/debuginfo"
	data, err := debuginfodFetch(url, o.timeout)
	if err != nil {
		return nil, "", "debuginfod " + url + ": " + err.Error()
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, "", "debuginfod " + url + ": response not an ELF: " + err.Error()
	}
	return f, "debuginfod:" + o.baseURL, ""
}

// debuginfoOutcome 是一次建表过程中 Build ID → debuginfo 查询的如实统计
// （DebuginfoQuality 用）。
type debuginfoOutcome struct {
	// needed 是「带 Build ID 但本进程无符号、需要外部符号源」的文件数。
	// 无 Build ID 的 strip 文件无从查询，由 build_id_quality 单独标注。
	needed int
	// resolved 是从 debuginfo 解析出函数符号的文件数。
	resolved int
	// misses 是未命中数；lastMiss 是最近一次未命中原因（如实上报）。
	misses   int
	lastMiss string
	// debuginfodEnabled 记录本次查询是否允许外呼（reason 里如实说明）。
	debuginfodEnabled bool
}

// SetDebuginfoOptions 覆盖 Build ID → debuginfo 符号源配置（cmd/sensor 在
// 启动探针前调用一次；不调用即零值默认——本地 /usr/lib/debug、debuginfod
// 关闭，离线环境零外呼）。
func SetDebuginfoOptions(dirs []string, debuginfod bool, baseURL string, timeout time.Duration) {
	debuginfoMu.Lock()
	defer debuginfoMu.Unlock()
	debuginfoCfg = debuginfoOptions{
		dirs:       dirs,
		debuginfod: debuginfod,
		baseURL:    baseURL,
		timeout:    timeout,
	}
}

var (
	debuginfoMu  sync.RWMutex
	debuginfoCfg debuginfoOptions
)

// currentDebuginfo 返回当前配置（探针 New 时快照，启动后只读）。
func currentDebuginfo() debuginfoOptions {
	debuginfoMu.RLock()
	defer debuginfoMu.RUnlock()
	return debuginfoCfg
}
