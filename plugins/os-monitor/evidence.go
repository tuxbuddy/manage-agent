package main

// Evidence Contract v0 结构化证据面（manage-service#47）：把 cgroup CPU
// 节流窗口占比产出为 cpu.throttling 证据，与指标面并行输出——控制面
// bpftelemetry 路径摄取（data_type=42），可按 resource_id 查回，与
// Off-CPU 证据在同一诊断链共存。
//
// 契约出处：
//   - kind 登记：tuxbuddy/TuxBuddy docs/specs/evidence-contract.md §4
//     （cpu.throttling 为首批 kind，value=窗口节流占比、unit=percent，
//     与 §2 结构样例同口径）；
//   - 线格式：随 data_type=42（bpf-event/v1 内核事件）封装，发射前逐条过
//     共享校验器 bpfevent.ValidateEvent（kind 表同 system-monitor 四件套）。
//
// 质量口径（不伪造能力）：cgroup 源不可读 → quality=unsupported + reason
// （value 为线格式必填的占位 0，语义由 quality+reason 承载）；窗口内无
// 节流 → 不发帧（不是事件）；有节流 → quality=valid + value=真实占比。

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cgroup"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"google.golang.org/protobuf/proto"
)

const (
	// quality 四态（Evidence Contract §3；stale 由控制面按时间窗派生，
	// 节点侧产出 valid / unsupported / error）。
	QualityValid       = "valid"
	QualityStale       = "stale"
	QualityUnsupported = "unsupported"
	QualityError       = "error"

	// KindCPUThrottling 是证据 kind（Evidence Contract §4 首批登记，
	// bpf-event 共享 kind 表同批）。
	KindCPUThrottling = "cpu.throttling"

	// evidenceSchema 是证据记录携带的 bpf-event 线格式信封版本。
	evidenceSchema = "bpf-event/v1"
	// evidenceSource 是证据的采集来源标识（对齐 bpfevent.DefaultSource 口径）。
	evidenceSource = "manage-agent/os_monitor"
	// evidenceUnit 是节流占比的单位（bpf-event 单位表：percent）。
	evidenceUnit = "percent"
	// evidenceDataType 是控制面 plugindata 的内核事件类型
	// （manage-service internal/app/plugindata.DataTypeBPFKernelEvent）。
	evidenceDataType = 42
	// maxEvidenceRecords 是单轮证据上限（TopK 截断后远低于此；防帧膨胀）。
	maxEvidenceRecords = 256
	// evidenceFrameBudget 是单帧载荷预算（留 PluginData 外壳与压缩余量）。
	evidenceFrameBudget = sdk.MaxDataLen - 4*1024
)

var (
	// evidenceIDRe 是契约 evidence_id 形态（ev_ + 数字，对齐 system-monitor）。
	evidenceIDRe = regexp.MustCompile(`^ev_[0-9]+$`)
	// evidenceKindRe 是契约 kind 形态（≥2 段小写命名空间.指标）。
	evidenceKindRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
)

// Evidence 是 Evidence Contract v0 证据对象（§2 字段）+ bpf-event/v1 信封
// 字段（schema/labels，data_type=42 摄取校验必填/可选）。
type Evidence struct {
	EvidenceID  string   `json:"evidence_id"`
	ResourceID  string   `json:"resource_id"`
	Source      string   `json:"source"`
	Kind        string   `json:"kind"`
	ObservedAt  string   `json:"observed_at"`
	Value       *float64 `json:"value,omitempty"`
	Unit        string   `json:"unit,omitempty"`
	Window      string   `json:"window,omitempty"`
	Quality     string   `json:"quality"`
	Reason      string   `json:"reason,omitempty"`
	ArtifactRef string   `json:"artifact_ref,omitempty"`
	// Schema 是 bpf-event 线格式信封（data_type=42 校验必填）。
	Schema string `json:"schema"`
	// Labels 承载节流维度（cgroup 路径 / 容器 ID / v1|v2 / 增量计数）；
	// unsupported 记录同步携带 quality/reason（控制面 labels 列级可见）。
	Labels map[string]string `json:"labels,omitempty"`
}

// validate 按 Evidence Contract §2/§3 校验证据对象（bpf-event 侧规则由
// 共享校验器 bpfevent.ValidateEvent 把关，这里只管证据契约硬规则）。
func (e *Evidence) validate() error {
	if !evidenceIDRe.MatchString(e.EvidenceID) {
		return errors.New("evidence_id 需形如 ev_<数字>")
	}
	if strings.TrimSpace(e.ResourceID) == "" {
		return errors.New("resource_id 不能为空：证据必须绑定到具体资源")
	}
	if strings.TrimSpace(e.Source) == "" {
		return errors.New("source 不能为空")
	}
	if !evidenceKindRe.MatchString(e.Kind) {
		return errors.New("kind 需形如 cpu.throttling（小写命名空间.指标）")
	}
	switch e.Quality {
	case QualityValid:
		if e.Value == nil {
			return errors.New("quality=valid 必须带 value：没有读数就不能声称正常")
		}
		if e.Reason != "" {
			return errors.New("quality=valid 不得携带 reason")
		}
	case QualityStale, QualityUnsupported, QualityError:
		if strings.TrimSpace(e.Reason) == "" {
			return errors.New("quality 非 valid 时必须带 reason：说明为什么不是正常值")
		}
	default:
		return errors.New("quality 需为 valid/stale/unsupported/error")
	}
	return nil
}

// evidenceIDs 生成 ev_<数字> 形态的证据编号（契约 §2：采集方生成，
// 跨轮不重复——基数取毫秒时间戳，进程内递增）。
type evidenceIDs struct {
	next uint64
}

func newEvidenceIDs(now time.Time) *evidenceIDs {
	return &evidenceIDs{next: uint64(now.UnixMilli()) * 1000}
}

func (g *evidenceIDs) nextID() string {
	g.next++
	return "ev_" + strconv.FormatUint(g.next, 10)
}

// nodeResourceID 生成本机资源标识：res_<小写主机名，非字母数字→_>
// （对齐 system-monitor 会话资源推导口径：root@pi-01 → res_root_pi_01）。
func nodeResourceID() string {
	host, err := os.Hostname()
	if err != nil {
		return "res_unknown"
	}
	return resourceIDFromHostname(host)
}

// resourceIDFromHostname 是 nodeResourceID 的纯函数核（单测注入主机名）。
func resourceIDFromHostname(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_")
	if s == "" {
		return "res_unknown"
	}
	return "res_" + s
}

// windowStr 把采集窗口时长表达为契约 window 形态（"60s" / "1m" /
// 无窗口 → "instant"）。
func windowStr(d time.Duration) string {
	if d <= 0 {
		return "instant"
	}
	if d%time.Minute == 0 {
		return strconv.FormatInt(int64(d.Minutes()), 10) + "m"
	}
	if d%time.Second == 0 {
		return strconv.FormatInt(int64(d.Seconds()), 10) + "s"
	}
	return strconv.FormatInt(int64(d.Milliseconds()), 10) + "ms"
}

// maxTagLen 是 labels/reason 单值截断长度（labels 值域有界，防超长路径
// 撑爆帧——完整 cgroup 路径仍在 cgroup 标签里，此处只兜 reason 极端值）。
const maxTagLen = 256

// truncTag 截断超长标签值（契约 reason 字段上限 255 的同口径兜底）。
func truncTag(s string) string {
	if len(s) <= maxTagLen {
		return s
	}
	return s[:maxTagLen]
}

// buildThrottleEvidence 把一轮 cgroup 节流采集结论转成 Evidence Contract v0
// 记录（manage-service#47 判据1：带 cgroup/container 维度与 rate）：
//   - 源不可读 → cpu.throttling 的 unsupported + reason（不伪造能力）；
//   - 首跑基线 / 窗口内无节流 → 空（无节流不是事件，不发帧）；
//   - 有节流 → 每个 cgroup 一条 valid，value=窗口占比（percent），
//     labels 带 cgroup 路径、cgroup_version、container_id（可提取时）
//     与三键增量（计数为字符串，labels 值域有界）。
//
// 有界：单轮 ≤ min(TopK, maxEvidenceRecords) 条（TopK 截断在采集器内）。
func buildThrottleEvidence(res cgroup.Result, resourceID string, window time.Duration, now time.Time) []Evidence {
	observed := now.UTC().Truncate(time.Second).Format(time.RFC3339)
	ids := newEvidenceIDs(now)
	out := make([]Evidence, 0, len(res.Groups)+1)

	if !res.Available {
		// 源缺席（判据2/契约 §3.1：不支持不得伪装成正常值）。
		labels := map[string]string{"quality": QualityUnsupported}
		reason := truncTag(res.Reason)
		if reason == "" {
			reason = "cgroup cpu.stat 源不可用"
		}
		labels["reason"] = reason
		zero := 0.0
		return append(out, Evidence{
			EvidenceID: ids.nextID(), ResourceID: resourceID, Source: evidenceSource,
			Kind: KindCPUThrottling, ObservedAt: observed, Value: &zero, Unit: evidenceUnit,
			Window: "instant", Quality: QualityUnsupported, Reason: reason,
			Schema: evidenceSchema, Labels: labels,
		})
	}
	if res.Baseline || len(res.Groups) == 0 {
		return out // 首跑只建基线 / 窗口内无节流 → 不是事件
	}

	for _, g := range res.Groups {
		if len(out) >= maxEvidenceRecords {
			break
		}
		labels := map[string]string{
			"cgroup":               g.Path,
			"cgroup_version":       g.Version,
			"nr_periods_delta":     strconv.FormatUint(g.DeltaPeriods, 10),
			"nr_throttled_delta":   strconv.FormatUint(g.DeltaThrottled, 10),
			"throttled_usec_delta": strconv.FormatUint(g.DeltaThrottledUS, 10),
		}
		if g.ContainerID != "" {
			labels["container_id"] = g.ContainerID
		}
		rate := g.RatePercent
		out = append(out, Evidence{
			EvidenceID: ids.nextID(), ResourceID: resourceID, Source: evidenceSource,
			Kind: KindCPUThrottling, ObservedAt: observed, Value: &rate, Unit: evidenceUnit,
			Window: windowStr(window), Quality: QualityValid,
			Schema: evidenceSchema, Labels: labels,
		})
	}
	return out
}

// pushEvidence 把证据记录按 data_type=42（bpf-event/v1 内核事件）封装成
// PluginData 推送：发射前逐条过 Evidence Contract 校验 + 共享 bpf-event
// 校验（宁缺毋滥——任何一条不合规整轮拒绝，不部分发送）；按帧预算分片，
// 单帧 ≤ sdk.MaxDataLen。
func pushEvidence(pluginName, version string, records []Evidence) error {
	if len(records) == 0 {
		return nil
	}
	if len(records) > maxEvidenceRecords {
		return fmt.Errorf("evidence 记录 %d 条超过上限 %d", len(records), maxEvidenceRecords)
	}
	raws := make([]json.RawMessage, 0, len(records))
	for i := range records {
		e := &records[i]
		if err := e.validate(); err != nil {
			return fmt.Errorf("evidence %s 不符合 Evidence Contract: %w", e.EvidenceID, err)
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("marshal evidence %s: %w", e.EvidenceID, err)
		}
		if err := bpfevent.ValidateEvent(raw); err != nil {
			return fmt.Errorf("evidence %s 不符合 bpf-event/v1: %w", e.EvidenceID, err)
		}
		if len(raw) > evidenceFrameBudget {
			return fmt.Errorf("evidence %s 单条 %d 字节超过帧预算 %d", e.EvidenceID, len(raw), evidenceFrameBudget)
		}
		raws = append(raws, raw)
	}
	// 按帧预算分片（每帧一个 JSON 数组载荷）。
	var frames [][]json.RawMessage
	var cur []json.RawMessage
	var curSize int
	for _, raw := range raws {
		if len(cur) > 0 && curSize+len(raw)+1 > evidenceFrameBudget {
			frames = append(frames, cur)
			cur, curSize = nil, 0
		}
		cur = append(cur, raw)
		curSize += len(raw) + 1
	}
	if len(cur) > 0 {
		frames = append(frames, cur)
	}
	for _, f := range frames {
		if err := pushEvidenceFrame(pluginName, version, f); err != nil {
			return err
		}
	}
	return nil
}

// pushEvidenceFrame 编码并推送单帧证据载荷（zlib + PluginData protobuf，
// 与指标面同一 SDK 通道）。
func pushEvidenceFrame(pluginName, version string, records []json.RawMessage) error {
	chunk, err := json.Marshal(records)
	if err != nil {
		return fmt.Errorf("marshal evidence 批次: %w", err)
	}
	pd := &agent.PluginData{
		Name: pluginName, Version: version,
		DataType: agent.DataType(evidenceDataType),
		Data:     [][]byte{chunk},
	}
	raw, err := proto.Marshal(pd)
	if err != nil {
		return fmt.Errorf("marshal PluginData: %w", err)
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return fmt.Errorf("compress: %w", err)
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("compress close: %w", err)
	}
	return sdk.Push(pluginName, buf.Bytes())
}
