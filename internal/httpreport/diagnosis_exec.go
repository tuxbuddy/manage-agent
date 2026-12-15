package httpreport

// diagnosis_exec.go 诊断任务执行器（manage-agent#66 节点侧）：
//
//   - 白名单模板 → ebpf-sensor 探针映射（镜像 manage-service
//     docs/DIAGNOSIS.md 的四模板注册表；非白名单结构化拒绝并留审计）；
//   - required_capability 前置校验（manage-service#41，diagnosis_capability.go）：
//     能力声明缺失 / 探针租约被他人占用 → 结构化 unsupported 拒收，探针
//     从未挂载；本地策略禁用沿用 DENIED_BY_LOCAL_POLICY 口径；
//   - 执行前过节点本地策略 CheckAction("diagnosis.probe")，并把策略快照写给
//     sensor 的 -policy-file 闸门（进程内 + 传感器内两道同源闸）；
//   - duration → -ttl（TTL 看门狗兜底卸载）+ 执行器强停时刻（先 TTL 后强停，
//     保证最后一窗记录吐完再 SIGTERM）；
//   - 采集 stdout JSON Lines → 结构化证据（内联 ≤256KiB，客户端先行裁剪）
//     + 制品（folded 火焰图 / 阻塞栈）走 agent artifact 通道回传；
//   - 取消 / 租约超时 → SIGTERM 优雅停探针 → 确认进程已退出（无残留）→
//     status=probe_unload 回传；
//   - 每次执行落一行审计日志（task/attempt/template/duration/result；
//     operator 由控制面创建审计记录，节点契约不下发该字段）。
//
// 模板映射表（issue #66 判据的执行语义）：
//
//	| 模板           | sensor 调用                                | 制品                |
//	|----------------|--------------------------------------------|---------------------|
//	| cpu_profile    | -probe profile [-profile-pid/-profile-cgroup] [-profile-freq] -profile-duration | folded 火焰图（必需） |
//	| sched_offcpu   | -probe offcpu [-offcpu-threshold]          | offcpu.stacks folded（尽力而为） |
//	| blockio_slow   | -probe blockio [-slow-io-threshold]        | —（直方图内联证据）  |
//	| net_path       | -probe tcp,reclaim（重传 + skb 丢包点）     | —（事件内联证据）    |
//
// 所有模板附加 -ttl <duration+30s> 与 -policy-file <data_dir>/diagnosis/
// sensor-policy.yaml。不认识的模板 / 缺 sensor 二进制 / 探针被降级跳过，
// 一律结构化 failed 回传（不臆造成功），且 unload_confirmed 如实反映
// 「节点从未挂载探针」。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oekit/logx"
	"gopkg.in/yaml.v3"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/sensorline"
)

const (
	// diagnosisDefaultDurationSec / diagnosisMaxDurationSec 镜像控制面缺省
	// （60s 缺省 / 600s 上限，DIAGNOSIS_MAX_DURATION_SEC 同值）：节点侧再
	// 兜底一次，防止被篡改的下发把探针挂成常驻。
	diagnosisDefaultDurationSec = 60
	diagnosisMaxDurationSec     = 600

	// diagnosisTTLGrace 是 sensor -ttl 的附加宽限：TTL 看门狗在执行器进程
	// 死亡时兜底卸载 BPF（进程级残留防线）。必须晚于 profile 制品产出时刻
	// （profile-duration=duration），否则制品会被 TTL 抢先掐掉。
	diagnosisTTLGrace = 30 * time.Second
	// diagnosisStopAfter 是执行器在 duration 之后的强停时刻：此时 TTL 已
	// 触发、探针已 Close 并吐完最后一窗记录，SIGTERM 让进程优雅退出。
	// 约束：diagnosisTTLGrace < diagnosisStopAfter。
	diagnosisStopAfter = 40 * time.Second
	// diagnosisStopGrace 是 SIGTERM → SIGKILL 的宽限（sensor 收到 SIGTERM
	// 后走 signalContext 取消 → probes.Run 回收 → 正常退出）。
	diagnosisStopGrace = 10 * time.Second
	// diagnosisEarlySettle 是 cpu_profile 制品记录齐备后的静默等待
	// （profile.artifact 与 profile.pprof 相邻发射，留一个窗口防截断）。
	diagnosisEarlySettle = 2 * time.Second
	// diagnosisStopWait 是卸载指令等待在途执行收敛的上限。
	diagnosisStopWait = 30 * time.Second

	// maxEvidenceBytes 内联证据字节上限，与控制面
	// DIAGNOSIS_MAX_EVIDENCE_BYTES（缺省 256KiB）同值；节点侧先行裁剪，
	// 避免必被 4xx 拒绝的回传白跑一趟。
	maxEvidenceBytes = 256 << 10
	// maxCaptureLines 是 stdout 捕获行数上限（内存卫生；超限丢新行并在
	// 证据里如实计数）。
	maxCaptureLines = 4000
	// maxSensorStderr 是 sensor stderr 捕获上限。
	maxSensorStderr = 64 << 10
	// diagnosisMaxLineBytes 是诊断路径单行上限（profile.artifact 单行可达
	// ~1MiB；给足宽限但仍有界，超长行丢弃并计入 dropped）。
	diagnosisMaxLineBytes = 8 << 20
)

// diagnosisTemplate 是节点侧白名单模板条目：模板名 → 探针与证据口径。
type diagnosisTemplate struct {
	Name               string
	Probes             []string
	RequiredCapability string
	// ProducesArtifact 控制面强制要求结果带制品（cpu_profile 火焰图）。
	ProducesArtifact bool
	// StacksArtifact 节点侧尽力而为回传栈制品（sched_offcpu）。
	StacksArtifact bool
	// EventKindPrefixes 证据里保留的契约事件 kind 前缀。
	EventKindPrefixes []string
	// RecordNames 证据里保留的模板相关本地记录名（状态类记录恒保留）。
	RecordNames []string
}

// statusRecordNames 是所有模板恒保留的状态类记录（探针启停/降级/预算/
// 租约/CRI 状态）——它们是「诚实降级」的证据。
var statusRecordNames = map[string]bool{
	"probe.status":  true,
	"budget.status": true,
	"lease.status":  true,
	"cri.status":    true,
}

// diagnosisTemplates 节点侧白名单注册表，与 manage-service
// diagnosis.templates 四模板一一对应（镜像，防漂移靠 issue 判据测试）。
var diagnosisTemplates = map[string]diagnosisTemplate{
	"cpu_profile": {
		Name:               "cpu_profile",
		Probes:             []string{"profile"},
		RequiredCapability: "ebpf.oncpu",
		ProducesArtifact:   true,
		EventKindPrefixes:  []string{"profile."},
		RecordNames:        []string{"profile.artifact", "profile.pprof"},
	},
	"sched_offcpu": {
		Name:               "sched_offcpu",
		Probes:             []string{"offcpu"},
		RequiredCapability: "ebpf.offcpu",
		StacksArtifact:     true,
		RecordNames:        []string{"offcpu.stacks"},
	},
	"blockio_slow": {
		Name:               "blockio_slow",
		Probes:             []string{"blockio"},
		RequiredCapability: "ebpf.blockio",
		EventKindPrefixes:  []string{"blockio."},
		RecordNames:        []string{"blockio.slow", "blockio.stats"},
	},
	"net_path": {
		Name:               "net_path",
		Probes:             []string{"tcp", "reclaim"},
		RequiredCapability: "ebpf.net",
		EventKindPrefixes:  []string{"net."},
		RecordNames:        []string{"tcp.histograms", "skb.stats", "reclaim.stats"},
	},
}

// diagnosisRun 是一次在途诊断执行的控制句柄：卸载指令通过 requestStop
// 触发优雅停探针，执行 goroutine 完成回传后 close(done)。
type diagnosisRun struct {
	task   DiagnosisTask
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	stopped bool

	finishedFlag atomic.Bool
	done         chan struct{}
}

func newDiagnosisRun(parent context.Context, task DiagnosisTask) *diagnosisRun {
	ctx, cancel := context.WithCancel(parent)
	return &diagnosisRun{task: task, ctx: ctx, cancel: cancel, done: make(chan struct{})}
}

// requestStop 请求停止采样（幂等）：置 stopped 并取消 ctx，执行侧在检查点
// 与 waitSensor 的 select 里感知。
func (r *diagnosisRun) requestStop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.cancel()
}

func (r *diagnosisRun) isStopped() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopped
}

func (r *diagnosisRun) finish() {
	if r.finishedFlag.CompareAndSwap(false, true) {
		close(r.done)
	}
}

func (r *diagnosisRun) finished() bool { return r.finishedFlag.Load() }

// diagnosisExecutor 执行一次诊断任务并组装回传。
type diagnosisExecutor struct {
	client  *Client
	agentID func() uint64
	cfg     config.ControlPlaneConfig
	appCfg  *config.Config
	dataDir string
	pol     *policy.Engine
	log     logx.Logger

	// sensorBin 非空时直接使用（测试注入）；空则按 confdir/dataDir/PATH 解析。
	sensorBin string

	// probeLeasePath 探针租约文件路径（required_capability 前置校验的租约
	// 占用判定；生产用 probeLeaseDefaultPath，测试注入临时路径）。
	probeLeasePath string

	// 以下为可注入的时间/容量参数（测试用小值；生产用默认）。
	ttlGrace    time.Duration
	stopAfter   time.Duration
	stopGrace   time.Duration
	earlySettle time.Duration
	maxEvidence int
}

func newDiagnosisExecutor(client *Client, agentID func() uint64, cfg config.ControlPlaneConfig,
	appCfg *config.Config, dataDir string, pol *policy.Engine, log logx.Logger,
) *diagnosisExecutor {
	if log == nil {
		log = logx.Nop()
	}
	return &diagnosisExecutor{
		client: client, agentID: agentID, cfg: cfg, appCfg: appCfg,
		dataDir: dataDir, pol: pol, log: log,
		probeLeasePath: probeLeaseDefaultPath,
		ttlGrace:       diagnosisTTLGrace,
		stopAfter:      diagnosisStopAfter,
		stopGrace:      diagnosisStopGrace,
		earlySettle:    diagnosisEarlySettle,
		maxEvidence:    maxEvidenceBytes,
	}
}

// ---------------------------------------------------------------------------
// 模板参数 → sensor 命令行
// ---------------------------------------------------------------------------

// buildSensorArgs 把诊断任务映射为 sensor 命令行。params 只承载过滤与采样
// 参数（数值/字符串），不认识的键按契约忽略而不是失败；参数经白名单校验
// 后才进入命令行（节点自产命令行，不经 shell）。
func buildSensorArgs(task DiagnosisTask, tpl diagnosisTemplate, durationSec int,
	policyFile string, ttlGrace time.Duration,
) ([]string, error) {
	ttlSec := durationSec + int(ttlGrace/time.Second)
	args := make([]string, 0, 12)
	if policyFile != "" {
		args = append(args, "-policy-file", policyFile)
	}
	args = append(args, "-ttl", fmt.Sprintf("%ds", ttlSec))
	params := parseDiagnosisParams(task.Params)
	switch tpl.Name {
	case "cpu_profile":
		args = append(args, "-probe", "profile",
			"-profile-duration", fmt.Sprintf("%ds", durationSec))
		// pid 与 cgroup 互斥（sensor fail closed 拒绝组合）：节点侧只取其一，
		// pid 优先。
		if pid, ok := intParam(params, "pid"); ok && pid > 0 {
			args = append(args, "-profile-pid", strconv.Itoa(pid))
		} else if cgroup, ok := stringParam(params, "cgroup"); ok && validCgroupParam(cgroup) {
			args = append(args, "-profile-cgroup", cgroup)
		}
		if hz, ok := intParam(params, "sample_rate_hz"); ok &&
			(hz == 19 || hz == 49 || hz == 99) {
			args = append(args, "-profile-freq", strconv.Itoa(hz))
		}
	case "sched_offcpu":
		args = append(args, "-probe", "offcpu")
		if ms, ok := intParam(params, "offcpu_threshold_ms"); ok && ms > 0 && ms <= 60000 {
			args = append(args, "-offcpu-threshold", fmt.Sprintf("%dms", ms))
		}
	case "blockio_slow":
		args = append(args, "-probe", "blockio")
		if ms, ok := intParam(params, "slow_io_threshold_ms"); ok && ms > 0 && ms <= 60000 {
			args = append(args, "-slow-io-threshold", fmt.Sprintf("%dms", ms))
		}
	case "net_path":
		// tcp = 重传/RST/RTT；reclaim = net.skb_drop 丢包点（reason/device/
		// call-site）。两者合计覆盖模板语义「丢包/重传追踪」。
		args = append(args, "-probe", "tcp,reclaim")
	default:
		return nil, fmt.Errorf("template %q is not in the diagnosis whitelist", tpl.Name)
	}
	return args, nil
}

// parseDiagnosisParams 解析下发参数；非法 JSON / 非对象按空参数处理（节点
// 侧对不认识/不合规的键忽略而不是失败，控制面已做形态校验）。
func parseDiagnosisParams(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return map[string]any{}
	}
	return out
}

func intParam(params map[string]any, key string) (int, bool) {
	value, ok := params[key]
	if !ok {
		return 0, false
	}
	switch number := value.(type) {
	case float64:
		if number != float64(int(number)) || number > 1<<31 || number < -(1<<31) {
			return 0, false
		}
		return int(number), true
	case json.Number:
		parsed, err := number.Int64()
		if err != nil {
			return 0, false
		}
		return int(parsed), true
	}
	return 0, false
}

func stringParam(params map[string]any, key string) (string, bool) {
	value, ok := params[key]
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	return text, ok
}

// validCgroupParam 校验 cgroup 路径参数：允许 cgroup v2 绝对路径或相对
// /sys/fs/cgroup 的子路径，拒绝控制字符与 ".."（不进 shell，但保持参数
// 形态干净）。
func validCgroupParam(raw string) bool {
	if raw == "" || len(raw) > 512 {
		return false
	}
	for _, segment := range strings.Split(filepath.ToSlash(raw), "/") {
		if segment == ".." {
			return false
		}
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return strings.HasPrefix(raw, "/") || !strings.Contains(raw, "\\")
}

// ---------------------------------------------------------------------------
// sensor 捕获（stdout JSON Lines）
// ---------------------------------------------------------------------------

// sensorCapture 线程安全地捕获 sensor stdout：执行器的 Wait 保证所有 Write
// 在进程退出后完成，因此 stop 之后捕获即完整。
// 行切分与 JSON 行分类复用 internal/sensorline（与常驻事件流路径同一套）。
type sensorCapture struct {
	mu      sync.Mutex
	lineBuf *sensorline.LineBuffer
	lines   []string
	events  []map[string]any
	histos  []map[string]any
	records []map[string]any
	dropped int
}

func newSensorCapture() *sensorCapture {
	return &sensorCapture{lineBuf: sensorline.NewLineBuffer(diagnosisMaxLineBytes)}
}

// Write 实现行切分（sensor 按行写 JSON；profile.artifact 单行可达 ~1MiB）。
func (c *sensorCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lineBuf == nil {
		c.lineBuf = sensorline.NewLineBuffer(diagnosisMaxLineBytes)
	}
	before := c.lineBuf.Truncated()
	c.lineBuf.Feed(p, c.addLineLocked)
	if truncated := c.lineBuf.Truncated() - before; truncated > 0 {
		c.dropped += int(truncated)
	}
	return len(p), nil
}

func (c *sensorCapture) addLineLocked(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if len(c.lines) >= maxCaptureLines {
		c.dropped++
		return
	}
	c.lines = append(c.lines, line)
	rec := sensorline.Classify(line)
	switch rec.Kind {
	case sensorline.KindEvent:
		c.events = append(c.events, rec.Object)
	case sensorline.KindHistogram:
		c.histos = append(c.histos, rec.Object)
	case sensorline.KindLocal:
		c.records = append(c.records, rec.Object)
	}
}

func (c *sensorCapture) snapshot() (events, histos, records, lines []any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		events = append(events, e)
	}
	for _, h := range c.histos {
		histos = append(histos, h)
	}
	for _, r := range c.records {
		records = append(records, r)
	}
	for _, l := range c.lines {
		lines = append(lines, l)
	}
	return
}

// hasRecord 报告是否捕获到指定名称的本地记录。
func (c *sensorCapture) hasRecord(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.records {
		if recordName(r) == name {
			return true
		}
	}
	return false
}

// lastRecord 返回最后一条指定名称的记录（副本，避免锁外共享 map）。
func (c *sensorCapture) lastRecord(name string) (map[string]any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found map[string]any
	for _, r := range c.records {
		if recordName(r) == name {
			found = r
		}
	}
	if found == nil {
		return nil, false
	}
	out := make(map[string]any, len(found))
	for k, v := range found {
		out[k] = v
	}
	return out, true
}

func recordName(record map[string]any) string {
	return sensorline.RecordName(record)
}

// probeStarted 报告是否有探针真正挂载（probe.status phase=started）。
func (c *sensorCapture) probeStarted() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.records {
		if recordName(r) == "probe.status" {
			if phase, _ := r["phase"].(string); phase == "started" {
				return true
			}
		}
	}
	return false
}

// skipReasons 汇总探针未启动的结构化原因（降级/租约冲突/能力不足）。
func (c *sensorCapture) skipReasons() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, r := range c.records {
		if recordName(r) != "probe.status" {
			continue
		}
		phase, _ := r["phase"].(string)
		if phase != "skipped" && phase != "failed" {
			continue
		}
		reason, _ := r["reason"].(string)
		probe, _ := r["probe"].(string)
		out = append(out, fmt.Sprintf("%s: %s (%s)", probe, phase, reason))
	}
	return out
}

// droppedCount 返回因行数上限被丢弃的 stdout 行数（证据里如实计数）。
func (c *sensorCapture) droppedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

// ---------------------------------------------------------------------------
// sensor 进程控制
// ---------------------------------------------------------------------------

type sensorProcess struct {
	pid     int
	cmd     *exec.Cmd
	done    chan struct{} // Wait 返回且 stdout/stderr 拷贝完成后 close
	waitErr error
	stderr  *limitedBuffer
	exited  atomic.Bool
}

// startSensor 以独立进程组启动 sensor；stdout 直接写进 capture（exec 的
// 拷贝 goroutine 由 Wait 等待，退出即捕获完整）。
func startSensor(bin string, args []string, capture *sensorCapture,
) (*sensorProcess, error) {
	cmd := exec.Command(bin, args...)
	setProcessGroup(cmd)
	stderr := &limitedBuffer{limit: maxSensorStderr}
	cmd.Stdout = capture
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	sp := &sensorProcess{
		pid: cmd.Process.Pid, cmd: cmd, done: make(chan struct{}), stderr: stderr,
	}
	go func() {
		sp.waitErr = cmd.Wait() // 等 stdout/stderr 拷贝完成 → capture 完整
		sp.exited.Store(true)
		close(sp.done)
	}()
	return sp, nil
}

// stop 优雅停止：SIGTERM（sensor signalContext → 全量 BPF 卸载 → 退出），
// 宽限后 SIGKILL 兜底（内核随进程回收 BPF）。返回值 = 进程已退出（已收割，
// 即无残留）。
func (sp *sensorProcess) stop(grace time.Duration) bool {
	if sp.exited.Load() {
		return true
	}
	signalGroup(sp.cmd, syscall.SIGTERM)
	select {
	case <-sp.done:
		return true
	case <-time.After(grace):
	}
	signalGroup(sp.cmd, syscall.SIGKILL)
	select {
	case <-sp.done:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

// gone 复核探针无残留：cmd.Wait 返回即内核已收割该进程（ESRCH 可复核），
// sensor 又以独立进程组运行（无子进程逃逸）——进程消失即 BPF 随之回收
// （SIGTERM 走 signalContext 全量卸载；SIGKILL 由内核回收）。
// PID 被复用的极端情形下 signal 0 可能误报「仍存活」，以 Wait 的收割
// 结果为准，不据此把已确认的卸载翻回未确认。
func (sp *sensorProcess) gone() bool {
	return sp.exited.Load()
}

// ---------------------------------------------------------------------------
// 执行主流程
// ---------------------------------------------------------------------------

// execute 执行一个诊断任务，返回可直接回传的结果。所有出口都带
// unload_confirmed（如实反映「节点上是否还有本任务的探针」）。
func (e *diagnosisExecutor) execute(run *diagnosisRun) DiagnosisReport {
	task := run.task
	started := time.Now()
	tplName := strings.ToLower(strings.TrimSpace(task.Template))
	duration := task.DurationSec
	if duration <= 0 {
		duration = diagnosisDefaultDurationSec
	}
	if duration > diagnosisMaxDurationSec {
		duration = diagnosisMaxDurationSec
	}

	audit := func(report DiagnosisReport) DiagnosisReport {
		// 每次执行一行审计：task/attempt/template/duration/result。operator
		// 不在节点契约里（控制面创建审计已记录），这里以 task 身份留痕。
		e.log.Info("diagnosis task executed",
			"task_id", task.TaskID,
			"attempt_id", task.AttemptID,
			"template", tplName,
			"duration_sec", duration,
			"risk_level", task.RiskLevel,
			"required_capability", task.RequiredCapability,
			"status", report.Status,
			"actual_runtime_ms", report.ActualRuntimeMs,
			"unload_confirmed", report.UnloadConfirmed,
			"evidence_bytes", len(report.Evidence),
			"artifact_id", artifactIDOf(report.Artifact))
		return report
	}
	reject := func(message string) DiagnosisReport {
		// 结构化拒绝：节点从未挂载探针 → unload_confirmed 如实为 true。
		return audit(DiagnosisReport{
			Status: "failed", Message: message, UnloadConfirmed: true,
		})
	}

	// 1) 本地白名单 + required_capability 前置校验（manage-service#41）：
	//    不认识的模板 / 能力未声明 / 探针租约被他人占用，一律结构化拒绝
	//    （reason=unsupported capability=<name>），不得挂载任何探针。
	tpl, known := diagnosisTemplates[tplName]
	if !known {
		e.log.Warn("diagnosis task rejected: template not in local whitelist",
			"task_id", task.TaskID, "template", task.Template)
		return reject(fmt.Sprintf("template %q is not in the diagnosis whitelist", task.Template))
	}
	if message := e.capabilityReject(task, tpl); message != "" {
		e.log.Warn("diagnosis task rejected: required_capability unsupported",
			"task_id", task.TaskID, "template", tplName,
			"required_capability", task.RequiredCapability, "detail", message)
		return reject(message)
	}

	// 2) 节点本地策略：与 sensor -policy-file 同一道 CheckAction 闸。
	if decision := e.pol.CheckAction("diagnosis.probe"); !decision.Allowed {
		e.log.Warn("diagnosis task denied by local policy",
			"task_id", task.TaskID, "template", tplName, "reason", decision.Reason)
		return audit(DiagnosisReport{
			Status: "failed", Message: decision.Message(), UnloadConfirmed: true,
		})
	}
	// 3) 时长同样过策略上限（duration 即执行超时）。
	if decision := e.pol.CheckTimeout(time.Duration(duration) * time.Second); !decision.Allowed {
		e.log.Warn("diagnosis task denied by local policy",
			"task_id", task.TaskID, "template", tplName, "reason", decision.Reason)
		return audit(DiagnosisReport{
			Status: "failed", Message: decision.Message(), UnloadConfirmed: true,
		})
	}

	// 4) 卸载指令先于执行到达：从未挂载 → probe_unload 确认。
	if run.isStopped() {
		return audit(DiagnosisReport{
			Status:          "probe_unload",
			Message:         "卸载指令先于执行到达：节点未挂载探针",
			UnloadConfirmed: true,
		})
	}

	// 5) sensor 二进制与策略文件。
	sensorBin, err := e.resolveSensor()
	if err != nil {
		return reject("ebpf sensor unavailable: " + err.Error())
	}
	policyFile, err := e.writePolicyFile()
	if err != nil {
		return reject("write sensor policy file: " + err.Error())
	}
	args, err := buildSensorArgs(task, tpl, duration, policyFile, e.ttlGrace)
	if err != nil {
		return reject(err.Error())
	}

	// 6) 启动 sensor。
	capture := newSensorCapture()
	sp, err := startSensor(sensorBin, args, capture)
	if err != nil {
		return reject("start ebpf sensor: " + err.Error())
	}
	e.log.Info("diagnosis probe started",
		"task_id", task.TaskID, "template", tplName, "pid", sp.pid,
		"duration_sec", duration, "args", strings.Join(args, " "))

	// 7) 等待：取消 / 提前完成（制品齐）/ 强停时刻 / 进程自行退出。
	reason := e.waitSensor(run, sp, capture, tpl, duration, started)

	// 8) 停止 + 卸载确认。
	exited := sp.stop(e.stopGrace)
	unloadConfirmed := exited && sp.gone()
	if !exited {
		e.log.Warn("diagnosis sensor did not exit in time; manual check required",
			"task_id", task.TaskID, "pid", sp.pid)
	}
	elapsed := time.Since(started)

	// 9) 取消路径：已停/在停的探针按 probe_unload 回传（不臆造成功）。
	if reason == waitCanceled || run.isStopped() {
		message := "采样已停止并确认探针卸载（取消/租约超时）"
		if !unloadConfirmed {
			message = "停止探针未在宽限内确认退出（可能需人工排查残留）"
		}
		return audit(DiagnosisReport{
			Status:          "probe_unload",
			Message:         message,
			ActualRuntimeMs: elapsed.Milliseconds(),
			UnloadConfirmed: unloadConfirmed,
		})
	}

	// 10) 结束路径：按退出码 / 探针启动情况判定成败。
	exitCode := exitCodeOf(sp.waitErr)
	if exitCode == 3 {
		// sensor -policy-file 闸门拒绝（DENIED_BY_LOCAL_POLICY 审计已在其
		// stdout 记录），退出码 3 是稳定契约。
		return audit(DiagnosisReport{
			Status:          "failed",
			Message:         "DENIED_BY_LOCAL_POLICY: sensor policy gate rejected the probe launch",
			ActualRuntimeMs: elapsed.Milliseconds(),
			UnloadConfirmed: unloadConfirmed,
		})
	}
	if exitCode != 0 {
		return audit(DiagnosisReport{
			Status: "failed",
			Message: truncate(fmt.Sprintf("ebpf sensor exited with code %d: %s",
				exitCode, sp.stderr.String()), 400),
			ActualRuntimeMs: elapsed.Milliseconds(),
			UnloadConfirmed: unloadConfirmed,
		})
	}
	if !capture.probeStarted() {
		// 全部探针被降级/跳过（能力不足、租约冲突等）：诚实 failed，原因
		// 结构化带回，绝不臆造成功。
		reasons := capture.skipReasons()
		return audit(DiagnosisReport{
			Status:          "failed",
			Message:         truncate("no probe started: "+strings.Join(reasons, "; "), 400),
			ActualRuntimeMs: elapsed.Milliseconds(),
			UnloadConfirmed: unloadConfirmed,
		})
	}

	// 11) 证据 + 制品。
	evidence := buildDiagnosisEvidence(task, tpl, args, capture, exitCode)
	evidence, over := capEvidence(evidence, e.maxEvidence)
	if over {
		e.log.Warn("diagnosis evidence trimmed to inline cap",
			"task_id", task.TaskID, "cap_bytes", e.maxEvidence)
	}

	report := DiagnosisReport{
		Status:          "succeeded",
		Message:         "采样完成",
		ActualRuntimeMs: elapsed.Milliseconds(),
		UnloadConfirmed: unloadConfirmed,
		Evidence:        evidence,
	}

	// cpu_profile 的火焰图制品是控制面硬要求；上传失败如实 failed。
	if tpl.ProducesArtifact {
		artifact, err := e.uploadFoldedArtifact(run.ctx, task, capture, "profile.artifact",
			"profile-oncpu.folded")
		if err != nil {
			report.Status = "failed"
			report.Message = truncate("火焰图制品回传失败: "+err.Error(), 400)
			return audit(report)
		}
		report.Artifact = artifact
	}
	// sched_offcpu 的阻塞栈制品尽力而为：失败不改判成功（证据里已带栈），
	// 但必须留痕。
	if tpl.StacksArtifact {
		artifact, err := e.uploadFoldedArtifact(run.ctx, task, capture, "offcpu.stacks",
			"offcpu-stacks.folded")
		if err != nil {
			e.log.Warn("diagnosis stacks artifact upload failed",
				"task_id", task.TaskID, logx.ErrKey, err)
		} else {
			report.Artifact = artifact
		}
	}
	return audit(report)
}

// waitSensor 等待 sensor 的结束条件，返回原因。
func (e *diagnosisExecutor) waitSensor(run *diagnosisRun, sp *sensorProcess,
	capture *sensorCapture, tpl diagnosisTemplate, duration int, started time.Time,
) string {
	deadline := started.Add(time.Duration(duration)*time.Second + e.stopAfter)
	settleAt := started.Add(e.earlySettle)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-sp.done:
			return waitExited
		case <-run.ctx.Done():
			return waitCanceled
		case <-ticker.C:
			if tpl.ProducesArtifact &&
				capture.hasRecord("profile.artifact") && capture.hasRecord("profile.pprof") &&
				time.Now().After(settleAt) {
				return waitCompleted // 制品齐备，提前收口
			}
			if time.Now().After(deadline) {
				return waitCompleted
			}
		}
	}
}

const (
	waitExited    = "exited"
	waitCanceled  = "canceled"
	waitCompleted = "completed"
)

// ---------------------------------------------------------------------------
// 证据与制品
// ---------------------------------------------------------------------------

// buildDiagnosisEvidence 组装结构化内联证据：探针状态 + 模板相关契约事件 +
// 直方图 + 本地记录（重字段 folded/pprof 剥离，内容走制品通道）+ Top 栈。
func buildDiagnosisEvidence(task DiagnosisTask, tpl diagnosisTemplate, args []string,
	capture *sensorCapture, exitCode int,
) json.RawMessage {
	events, histos, records, _ := capture.snapshot()

	statusList := make([]any, 0, 8)
	templateRecords := make([]any, 0, 8)
	recordNames := make(map[string]bool, len(tpl.RecordNames))
	for _, name := range tpl.RecordNames {
		recordNames[name] = true
	}
	for _, raw := range records {
		record, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := recordName(record)
		switch {
		case statusRecordNames[name]:
			statusList = append(statusList, record)
		case recordNames[name]:
			templateRecords = append(templateRecords, stripHeavyFields(record))
		}
	}

	keptEvents := make([]any, 0, len(events))
	for _, raw := range events {
		event, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := event["kind"].(string)
		if kindMatchesPrefixes(kind, tpl.EventKindPrefixes) {
			keptEvents = append(keptEvents, event)
		}
	}
	keptHistos := make([]any, 0, len(histos))
	for _, raw := range histos {
		histo, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := histo["kind"].(string)
		if kindMatchesPrefixes(kind, tpl.EventKindPrefixes) {
			keptHistos = append(keptHistos, histo)
		}
	}

	evidence := map[string]any{
		"template":    tpl.Name,
		"probes":      tpl.Probes,
		"sensor_args": args,
		"exit_code":   exitCode,
	}
	if len(statusList) > 0 {
		evidence["probe_status"] = statusList
	}
	if len(keptEvents) > 0 {
		evidence["events"] = keptEvents
	}
	if len(keptHistos) > 0 {
		evidence["histograms"] = keptHistos
	}
	if len(templateRecords) > 0 {
		evidence["records"] = templateRecords
	}
	if stacks := topStacks(capture, tpl); len(stacks) > 0 {
		evidence["top_stacks"] = stacks
	}
	if dropped := capture.droppedCount(); dropped > 0 {
		evidence["capture_dropped_lines"] = dropped
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return json.RawMessage(`{"truncated":true,"reason":"evidence marshal failed"}`)
	}
	return raw
}

// stripHeavyFields 剥离证据里的大字段（内容走制品通道，内联只留元数据）。
func stripHeavyFields(record map[string]any) map[string]any {
	out := make(map[string]any, len(record)+2)
	for key, value := range record {
		switch key {
		case "folded":
			if text, ok := value.(string); ok {
				out["folded_bytes"] = len(text)
			}
		case "pprof":
			if text, ok := value.(string); ok {
				out["pprof_bytes"] = len(text)
			}
		default:
			out[key] = value
		}
	}
	return out
}

func kindMatchesPrefixes(kind string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(kind, prefix) {
			return true
		}
	}
	return false
}

// topStacks 从模板制品记录里取 Top 阻塞栈 / 热点栈（内联证据用）。
func topStacks(capture *sensorCapture, tpl diagnosisTemplate) []any {
	switch tpl.Name {
	case "sched_offcpu":
		record, ok := capture.lastRecord("offcpu.stacks")
		if !ok {
			return nil
		}
		raw, ok := record["stacks"].([]any)
		if !ok {
			return nil
		}
		limit := 10
		if len(raw) < limit {
			limit = len(raw)
		}
		return raw[:limit]
	case "cpu_profile":
		record, ok := capture.lastRecord("profile.artifact")
		if !ok {
			return nil
		}
		folded, _ := record["folded"].(string)
		return topStacksFromFolded(folded, 10)
	}
	return nil
}

// topStacksFromFolded 解析 folded 文本（"frame;frame count"，按 count 降序）
// 的前 n 行为 {stack, count}。
func topStacksFromFolded(folded string, n int) []any {
	out := make([]any, 0, n)
	for _, line := range strings.Split(folded, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		index := strings.LastIndex(line, " ")
		if index <= 0 {
			continue
		}
		count, err := strconv.ParseUint(line[index+1:], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"stack": line[:index], "count": count})
		if len(out) >= n {
			break
		}
	}
	return out
}

// capEvidence 客户端侧证据字节上限：超限先整体丢弃大块（events →
// histograms → records → probe_status），仍超则只留骨架并标注 truncated。
// 返回 (证据, 是否发生裁剪)。
func capEvidence(raw json.RawMessage, limit int) (json.RawMessage, bool) {
	if limit <= 0 {
		limit = maxEvidenceBytes
	}
	if len(raw) <= limit {
		return raw, false
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return json.RawMessage(fmt.Sprintf(
			`{"truncated":true,"reason":"evidence exceeds %d bytes"}`, limit)), true
	}
	for _, field := range []string{"events", "histograms", "records", "probe_status", "top_stacks"} {
		delete(payload, field)
		payload["truncated"] = true
		payload["reason"] = fmt.Sprintf("inline evidence exceeds %d bytes; full output available via artifact channel", limit)
		raw, err := json.Marshal(payload)
		if err == nil && len(raw) <= limit {
			return raw, true
		}
	}
	// 逐级丢弃后仍超（单字段巨大）：只留骨架。
	skeleton := map[string]any{
		"template":  payload["template"],
		"truncated": true,
		"reason":    fmt.Sprintf("inline evidence exceeds %d bytes", limit),
	}
	raw, err := json.Marshal(skeleton)
	if err != nil || len(raw) > limit {
		return json.RawMessage(fmt.Sprintf(
			`{"truncated":true,"reason":"evidence exceeds %d bytes"}`, limit)), true
	}
	return raw, true
}

// uploadFoldedArtifact 把记录里的 folded 文本写盘并走 agent artifact 通道
// 上传，返回登记用的引用（artifact_id + sha256 + bytes）。
func (e *diagnosisExecutor) uploadFoldedArtifact(ctx context.Context, task DiagnosisTask,
	capture *sensorCapture, recordName, filename string,
) (*DiagnosisArtifact, error) {
	record, ok := capture.lastRecord(recordName)
	if !ok {
		return nil, fmt.Errorf("sensor did not emit %s", recordName)
	}
	folded, _ := record["folded"].(string)
	if strings.TrimSpace(folded) == "" {
		return nil, fmt.Errorf("%s has no folded content", recordName)
	}
	dir := filepath.Join(e.dataDir, "diagnosis", fmt.Sprintf("task-%d", task.TaskID))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(folded), 0o640); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	uploaded, err := e.client.UploadArtifact(ctx, e.agentID(), filename, filename, file, info.Size())
	if err != nil {
		return nil, fmt.Errorf("upload artifact: %w", err)
	}
	return &DiagnosisArtifact{
		ArtifactID: uploaded.ID,
		SHA256:     uploaded.SHA256,
		Bytes:      uploaded.Size,
	}, nil
}

// ---------------------------------------------------------------------------
// sensor 定位 / 策略文件 / 残留清理
// ---------------------------------------------------------------------------

// resolveSensor 解析 ebpf-sensor 可执行文件：
//  1. 测试注入的 sensorBin；
//  2. <plugins_conf_dir>/ebpf_sensor.yaml(.yml) 的 exec_path（插件安装位）；
//  3. <data_dir>/plugins/bin/ebpf_sensor|ebpf-sensor（默认安装位）；
//  4. PATH 上的 ebpf_sensor|ebpf-sensor。
func (e *diagnosisExecutor) resolveSensor() (string, error) {
	if bin := strings.TrimSpace(e.sensorBin); bin != "" {
		if info, err := os.Stat(bin); err == nil && !info.IsDir() {
			return bin, nil
		}
		return "", fmt.Errorf("sensor binary %q not found", bin)
	}
	if dir := strings.TrimSpace(e.cfg.PluginsConfDir); dir != "" {
		for _, name := range []string{"ebpf_sensor.yaml", "ebpf_sensor.yml"} {
			path := filepath.Join(dir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var meta struct {
				ExecPath string `yaml:"exec_path"`
			}
			if err := yaml.Unmarshal(data, &meta); err != nil {
				continue
			}
			if bin := strings.TrimSpace(meta.ExecPath); bin != "" {
				if info, err := os.Stat(bin); err == nil && !info.IsDir() {
					return bin, nil
				}
			}
		}
	}
	if e.dataDir != "" {
		for _, name := range []string{"ebpf_sensor", "ebpf-sensor"} {
			bin := filepath.Join(e.dataDir, "plugins", "bin", name)
			if info, err := os.Stat(bin); err == nil && !info.IsDir() {
				return bin, nil
			}
		}
	}
	for _, name := range []string{"ebpf_sensor", "ebpf-sensor"} {
		if bin, err := exec.LookPath(name); err == nil {
			return bin, nil
		}
	}
	return "", fmt.Errorf(
		"ebpf sensor binary not found (plugins_conf_dir/ebpf_sensor.yaml exec_path, <data_dir>/plugins/bin, or PATH)")
}

// policyFilePath 是写给 sensor -policy-file 的策略快照路径（同时作为
// reapOrphanSensors 的进程标记）。
func (e *diagnosisExecutor) policyFilePath() string {
	return filepath.Join(e.dataDir, "diagnosis", "sensor-policy.yaml")
}

// writePolicyFile 把节点本地策略序列化给 sensor 的 -policy-file 闸门
// （sensor 内部对同一份配置再做一次 CheckAction("diagnosis.probe")）。
//
// 快照取启动配置（appCfg）：控制面热下发 policy.* 时进程内引擎 pol 会同步
// 更新（更严的新策略先生效），磁盘快照可能偏旧——偏差方向恒为 fail closed
// （旧策略更严 → sensor 拒绝；旧策略更宽 → 进程内闸已先拒绝），不会出现
// 「引擎拒绝但 sensor 放行」的绕过。appCfg 为 nil（测试）时跳过。
func (e *diagnosisExecutor) writePolicyFile() (string, error) {
	if e.appCfg == nil {
		return "", nil
	}
	raw, err := yaml.Marshal(struct {
		Policy config.PolicyConfig `yaml:"policy"`
	}{Policy: e.appCfg.Policy})
	if err != nil {
		return "", err
	}
	path := e.policyFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// reapOrphanSensors 清理上一代 agent 留下的孤儿 sensor（agent 崩溃/强杀
// 后子进程可能仍在；其 -policy-file 参数带 dataDir 标记可定位）。Linux 与
// macOS 均有 ps；ps 失败只告警不阻塞（TTL 看门狗仍是 BPF 残留兜底）。
func (e *diagnosisExecutor) reapOrphanSensors() {
	if e.dataDir == "" {
		return
	}
	marker := e.policyFilePath()
	output, err := exec.Command("ps", "-eo", "pid=,args=").Output()
	if err != nil {
		e.log.Warn("orphan sensor scan failed", logx.ErrKey, err)
		return
	}
	self := os.Getpid()
	reaped := 0
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, marker) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid == self {
			continue
		}
		// signal 0 复核进程仍在（ESRCH = 已消失，跳过）。
		if syscall.Kill(pid, 0) != nil {
			continue
		}
		// SIGTERM 优雅卸载；sensor 收敛后退出，残留由 TTL 再兜底。
		if err := syscall.Kill(pid, syscall.SIGTERM); err == nil {
			reaped++
			e.log.Warn("reaped orphan ebpf sensor from previous agent life",
				"pid", pid)
		}
	}
	if reaped > 0 {
		e.log.Info("orphan sensor reap finished", "count", reaped)
	}
}

// ---------------------------------------------------------------------------
// 回传（Outbox 持久化路径）
// ---------------------------------------------------------------------------

// reportDiagnosisWithRetry 直传回传（无 Outbox 时的退化路径）。
func reportDiagnosisWithRetry(ctx context.Context, client *Client, agentID, taskID uint64,
	report DiagnosisReport,
) error {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = client.ReportDiagnosis(ctx, agentID, taskID, report); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * time.Second):
		}
	}
	return err
}

// deliverDiagnosisReport 把诊断结果投递给控制面：有 Outbox 时先落盘再投递
// （attempt/fencing 随载荷做幂等去重），失败由 Dispatcher 补发；无 Outbox
// 时退化为 3 次重试直传。与 command/ops 结果同一条持久化路径。
// 返回投递错误（outbox.ErrDuplicate = 已有未投递结果，本次被去重跳过）。
func deliverDiagnosisReport(ctx context.Context, ob *outbox.Store, client *Client,
	agentID, taskID uint64, report DiagnosisReport, log logx.Logger,
) error {
	if ob == nil {
		err := reportDiagnosisWithRetry(ctx, client, agentID, taskID, report)
		if err != nil && ctx.Err() == nil {
			log.Warn("report diagnosis result failed", "task_id", taskID, logx.ErrKey, err)
		}
		return err
	}
	payload, err := json.Marshal(report)
	if err != nil {
		log.Warn("marshal diagnosis report; sending without outbox",
			"task_id", taskID, logx.ErrKey, err)
		return reportDiagnosisWithRetry(ctx, client, agentID, taskID, report)
	}
	taskKey := strconv.FormatUint(taskID, 10)
	err = outbox.SendWithOutbox(ctx, ob, kindDiagnosis, taskKey, taskID, agentID, "", payload,
		func(sendCtx context.Context, entry outbox.Entry) error {
			sent := report
			sent.Attempt = entry.Attempt
			sent.FencingToken = entry.FencingToken
			return reportDiagnosisWithRetry(sendCtx, client, agentID, entry.RefID, sent)
		}, log)
	if err != nil && !errors.Is(err, outbox.ErrDuplicate) && ctx.Err() == nil {
		log.Warn("diagnosis result left pending in outbox; dispatcher will re-deliver",
			"task_id", taskID, logx.ErrKey, err)
	}
	return err
}

func artifactIDOf(artifact *DiagnosisArtifact) uint64 {
	if artifact == nil {
		return 0
	}
	return artifact.ArtifactID
}

func exitCodeOf(waitErr error) int {
	if waitErr == nil {
		return 0
	}
	if exitErr, ok := waitErr.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}
