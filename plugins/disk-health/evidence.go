package main

// Evidence Contract v0 结构化证据面（issue #59）：把坏盘预警（kmsg I/O
// 错误 → blockio.error）、SMART 劣化（→ disk.smart）与 EDAC 纠错计数
// （→ memory.edac）产出为契约证据对象，与指标面并行输出。
//
// 契约出处：
//   - 证据结构/质量语义：tuxbuddy/TuxBuddy docs/specs/evidence-contract.md
//     §2/§3（evidence_id / resource_id / kind / quality / reason 强制配对），
//     kind 登记见 §4（blockio.error / disk.smart / memory.edac 已登记）；
//     校验口径对齐 system-monitor monitor-core::evidence。
//   - 线格式：随 data_type=42（bpf-event/v1 内核事件）封装走控制面
//     bpftelemetry 摄取（manage-service#8 路径，可按 resource_id 查回），
//     因此每条记录同时携带 bpf-event 信封字段（schema/kind/observed_at/
//     value/unit）——bpf 校验忽略未知字段，证据契约字段在 payload_json
//     原样透传、labels 同步携带 quality/reason 供控制面列级可见。
//
// 质量口径（不伪造能力）：源缺失 → quality=unsupported + reason（value 为
// bpf 线格式必填的占位 0，语义由 quality+reason 承载，绝不冒充读数）；
// 有读数的预警 → quality=valid + value=真实计数。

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

	// 证据 kind（Evidence Contract §4 登记；与 bpf-event/v1 共享命名表同批）。
	KindBlockioError = "blockio.error"
	KindDiskSmart    = "disk.smart"
	KindMemoryEDAC   = "memory.edac"

	// evidenceSchema 是证据记录携带的 bpf-event 线格式信封版本。
	evidenceSchema = "bpf-event/v1"
	// evidenceSource 是证据的采集来源标识（对齐 bpfevent.DefaultSource 口径）。
	evidenceSource = "manage-agent/disk_health"
	// evidenceUnit 是三类 kind 的共享单位（bpf-event 单位表：count）。
	evidenceUnit = "count"
	// evidenceDataType 是控制面 plugindata 的内核事件类型
	// （manage-service internal/app/plugindata.DataTypeBPFKernelEvent）。
	evidenceDataType = 42
	// maxEvidenceRecords 是单轮证据上限（findings 现实远低于此；防帧膨胀）。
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
	// Labels 承载发现维度（dev/attr/mc…）；unsupported 记录同步携带
	// quality/reason（控制面 labels 列级可见，对齐 ebpf-sensor 质量标注口径）。
	Labels map[string]string `json:"labels,omitempty"`
	// CollectionStatus 是事件触发取证的状态（issue #74；ok/partial/
	// unsupported/timeout/error），与 quality 的映射见 buildForensicEvidence。
	CollectionStatus string `json:"collection_status,omitempty"`
	// NVMe / SCSI 是只读取证节（issue #74；字段对齐华佗，随记录透传，
	// bpf-event 校验忽略未知字段）。
	NVMe *NVMeForensics `json:"nvme,omitempty"`
	SCSI *SCSIForensics `json:"scsi,omitempty"`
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
		return errors.New("kind 需形如 disk.smart（小写命名空间.指标）")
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

// windowString 把采集窗口时长表达为契约 window 形态（"65m" / "45s" /
// 无窗口 → "instant"）。
func windowString(d time.Duration) string {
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

// buildEvidence 把一轮采集结论转成 Evidence Contract v0 记录（issue #59）：
//   - 坏盘预警：kmsg 窗口 I/O 错误 → blockio.error（valid，value=窗口错误数）；
//   - SMART 劣化：非零坏盘三要素/介质错误/寿命越界 → disk.smart（valid，
//     value=对应计数，labels 带 dev/attr/source/level；上升趋势的计数必然
//     非零，由同一批记录天然覆盖——纯 percentage_used 低于 80% 的趋势仍以
//     disk_health.risk 的 reason 呈现，不单独出证据）；
//   - EDAC：mc 计数非零 → memory.edac（valid，value=ue，labels 带 ce/ue）；
//   - 源缺席（SMART/kmsg/EDAC 不可用）→ 对应 kind 的 unsupported + reason
//     记录（value 为线格式必填占位 0，语义由 quality+reason 承载）。
//
// 有界：单轮 ≤ maxEvidenceRecords 条。
func buildEvidence(res *CollectResult, resourceID string, now time.Time) []Evidence {
	observed := now.UTC().Truncate(time.Second).Format(time.RFC3339)
	ids := newEvidenceIDs(now)
	var out []Evidence
	add := func(e Evidence) {
		if len(out) >= maxEvidenceRecords {
			return
		}
		out = append(out, e)
	}
	// valid 记录骨架（quality=valid + 真实读数前置）。
	valid := func(kind, window string, value float64, labels map[string]string) Evidence {
		return Evidence{
			EvidenceID: ids.nextID(), ResourceID: resourceID, Source: evidenceSource,
			Kind: kind, ObservedAt: observed, Value: fptr(value), Unit: evidenceUnit,
			Window: window, Quality: QualityValid, Schema: evidenceSchema, Labels: labels,
		}
	}
	// unsupported 记录骨架（reason 必带；labels 同步携带质量标注）。
	unsupported := func(kind, reason string, labels map[string]string) Evidence {
		if labels == nil {
			labels = map[string]string{}
		}
		labels["quality"] = QualityUnsupported
		labels["reason"] = truncTag(reason)
		return Evidence{
			EvidenceID: ids.nextID(), ResourceID: resourceID, Source: evidenceSource,
			Kind: kind, ObservedAt: observed, Value: fptr(0), Unit: evidenceUnit,
			Window: "instant", Quality: QualityUnsupported, Reason: truncTag(reason),
			Schema: evidenceSchema, Labels: labels,
		}
	}

	// 逐设备：SMART 劣化计数 + kmsg 窗口错误。
	for _, d := range res.Devices {
		if d.SMART != nil {
			s := d.SMART
			findings := []struct {
				attr  string
				value float64
				hit   bool
			}{
				{"reallocated_sector_ct", float64(s.Reallocated), s.Reallocated > 0},
				{"current_pending_sector", float64(s.Pending), s.Pending > 0},
				{"offline_uncorrectable", float64(s.Uncorrectable),
					s.Uncorrectable >= riskCriticalUncorrectable},
				{"media_errors", float64(s.MediaErrors),
					s.MediaErrors >= riskCriticalMediaErrors},
				{"percentage_used", float64(s.PercentageUsed),
					s.PercentageUsed >= riskWarnPercentUsed},
			}
			for _, f := range findings {
				if !f.hit {
					continue
				}
				add(valid(KindDiskSmart, "instant", f.value, map[string]string{
					"dev": d.Dev, "attr": f.attr, "source": s.Source, "level": d.Level,
				}))
			}
		}
		if d.KmsgErrors > 0 {
			add(valid(KindBlockioError, windowString(res.Lookback), float64(d.KmsgErrors),
				map[string]string{"dev": d.Dev, "level": d.Level}))
		}
	}

	// EDAC：mc 级计数非零（ue 为 value，ce 进 labels）。
	if res.EDAC.Available {
		for _, mc := range res.EDAC.MCs {
			if mc.CE == 0 && mc.UE == 0 {
				continue
			}
			add(valid(KindMemoryEDAC, "instant", float64(mc.UE), map[string]string{
				"mc":       mc.ID,
				"ce_count": strconv.FormatUint(mc.CE, 10),
				"ue_count": strconv.FormatUint(mc.UE, 10),
			}))
		}
	}

	// 源缺席（判据 2：不支持的源显式 unsupported + reason）。
	var smartMissing int
	var smartErrs []string
	for _, d := range res.Devices {
		if d.SMART != nil {
			continue
		}
		smartMissing++
		if d.SMARTErr != "" && len(smartErrs) < 3 {
			smartErrs = append(smartErrs, d.Dev+": "+d.SMARTErr)
		}
	}
	if smartMissing > 0 {
		reason := "SMART 不可达（" + strconv.Itoa(smartMissing) + " 台）"
		if len(smartErrs) > 0 {
			reason += ": " + strings.Join(smartErrs, "; ")
		}
		add(unsupported(KindDiskSmart, reason, map[string]string{
			"devices": strconv.Itoa(smartMissing),
		}))
	}
	if !res.Kmsg.Available && res.Kmsg.Reason != "" {
		add(unsupported(KindBlockioError, "kmsg 兜底源不可用: "+res.Kmsg.Reason, nil))
	}
	if !res.EDAC.Available && res.EDAC.Reason != "" {
		add(unsupported(KindMemoryEDAC, "EDAC 源不可用: "+res.EDAC.Reason, nil))
	}
	return out
}

// forensicValue 是取证记录的 value：头条缺陷/介质错误计数（取证节承载
// 细节；无该字段时为 0——语义由 collection_status + nvme/scsi 节承载，
// 绝不拿其它读数冒充）。
func forensicValue(fr ForensicResult) float64 {
	if fr.NVMe != nil && fr.NVMe.MediaErrorsTotal != nil {
		return float64(*fr.NVMe.MediaErrorsTotal)
	}
	if fr.SCSI != nil {
		if fr.SCSI.GrownDefectCount != nil {
			return float64(*fr.SCSI.GrownDefectCount)
		}
		if fr.SCSI.PendingDefects != nil {
			return float64(fr.SCSI.PendingDefects.Count)
		}
	}
	return 0
}

// buildForensicEvidence 把事件触发的只读取证结论转成 Evidence Contract v0
// 记录（issue #74 判据：对齐契约、复用既有发射链路）：
//   - kind 复用已登记的 disk.smart（共享 kind 表与控制面 ingest 白名单
//     均已在册；nvme/scsi 取证节与 collection_status 随记录透传，bpf 校验
//     忽略未知字段）；
//   - cooldown 抑制（Executed=false）→ 不发证据：原始事件已由
//     buildEvidence 独立记录，冷却期不丢事件、也不伪造取证；
//   - ok/partial → quality=valid + value=头条计数；partial 的原因进
//     labels（契约规定 valid 不得携带 reason）；
//   - unsupported/timeout/error → quality=unsupported/error + reason
//     （value 为线格式必填占位 0，语义由 quality+reason 承载）。
//
// 有界：单轮 ≤ maxEvidenceRecords 条。
func buildForensicEvidence(recs []ForensicResult, resourceID string, now time.Time) []Evidence {
	if len(recs) == 0 {
		return nil
	}
	observed := now.UTC().Truncate(time.Second).Format(time.RFC3339)
	ids := newEvidenceIDs(now)
	out := make([]Evidence, 0, len(recs))
	for _, fr := range recs {
		if !fr.Executed || fr.Status == ForensicCooldown {
			continue // 未执行（冷却抑制）：无取证可呈报
		}
		if len(out) >= maxEvidenceRecords {
			break
		}
		labels := map[string]string{
			"dev":               fr.Dev,
			"trigger":           fr.Trigger,
			"collection_status": fr.Status,
		}
		if fr.Source != "" {
			labels["source"] = fr.Source
		}
		reason := truncTag(strings.Join(fr.Reasons, "; "))
		value := forensicValue(fr)

		var quality string
		switch fr.Status {
		case ForensicOK, ForensicPartial:
			quality = QualityValid
			if reason != "" {
				// partial：原因只进 labels（valid 不得带 reason）。
				labels["reason"] = reason
			}
		case ForensicUnsupported:
			quality = QualityUnsupported
		case ForensicTimeout, ForensicError:
			quality = QualityError
		default:
			quality = QualityError // 未知状态按 error 兜底（不冒充正常）
		}
		if quality != QualityValid {
			if reason == "" {
				reason = "取证 " + fr.Status // 契约 §3：非 valid 必带 reason（结构化兜底）
			}
			labels["quality"] = quality
			labels["reason"] = reason
		}

		e := Evidence{
			EvidenceID: ids.nextID(), ResourceID: resourceID, Source: evidenceSource,
			Kind: KindDiskSmart, ObservedAt: observed, Value: fptr(value),
			Unit: evidenceUnit, Window: "instant", Quality: quality,
			Schema: evidenceSchema, Labels: labels,
			CollectionStatus: fr.Status, NVMe: fr.NVMe, SCSI: fr.SCSI,
		}
		if quality != QualityValid {
			e.Reason = reason
		}
		out = append(out, e)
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

// pushEvidenceFrame 编码并推送单帧证据载荷。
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
