package main

import (
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// DeviceResult 是单设备采集与评估结论。
type DeviceResult struct {
	Dev        string
	SMART      *SMARTData // nil = SMART 不可达
	SMARTErr   string     // SMART 不可达原因（结构化）
	Level      string     // 风险等级（Level* 常量）
	Reason     string     // 等级依据（阈值/趋势/kmsg 兜底）
	KmsgErrors int64      // 归属本盘的 kmsg 窗口错误行数
}

// CollectResult 是一轮采集的完整结论。
//
// Status 是**采集覆盖度**（ok=主来源健康 / degraded=走了兜底 /
// unsupported=全不可用），与单设备 Level（磁盘健康风险）是两个维度：
// 盘在坏时 status 依然可以是 ok（采集正常地发现了坏盘）。
type CollectResult struct {
	Mode    string // smart | kmsg | unsupported
	Status  string // ok | degraded | unsupported
	Reason  string // 降级/不支持原因（Status != ok 时非空）
	Note    string // 附注（次要来源不可用、状态文件异常等）
	Devices []DeviceResult
	Kmsg    KmsgScan
	EDAC    EDACResult  // EDAC 内存纠错采集结论（issue #57）
	Hwmon   HwmonResult // hwmon 采集结论（issue #58）
	// PlatformRisks 是无法归属到磁盘的芯片温度越界（issue #58 判据 3，
	// 指标以 scope=platform 进 disk_health.risk）。
	PlatformRisks []PlatformRisk
	// Lookback 是 kmsg 兜底扫描的时间窗口（证据 window 用，issue #59）。
	Lookback time.Duration
	StateOK  bool // 趋势状态可用（可读或首跑可建）
	// Forensics 是本轮事件触发的只读取证结论（issue #74；含 cooldown
	// 抑制态——抑制行只出指标不出证据）。
	Forensics []ForensicResult
}

// metricTagTrunc 是单标签值长度上限（防单条消息膨胀；SDK 单帧 200KB）。
const metricTagTrunc = 300

func truncTag(s string) string {
	if len(s) > metricTagTrunc {
		return s[:metricTagTrunc]
	}
	return s
}

func fptr(v float64) *float64 { return &v }

// buildGroups 把采集结论组装成指标分组（每指标带 dev/mode/reason 标签，
// 标签值有界）。
func buildGroups(res *CollectResult) []*agent.MetricGroup {
	now := uint64(nowUnixNano())
	var metrics []*agent.Metric

	// 全局：采集状态（覆盖度维度）。
	statusTags := map[string]string{"mode": res.Mode}
	if res.Reason != "" {
		statusTags["reason"] = truncTag(res.Reason)
	}
	if res.Note != "" {
		statusTags["note"] = truncTag(res.Note)
	}
	statusVal := res.Status
	metrics = append(metrics, &agent.Metric{
		Name: "disk_health.status", TsNs: now, StrValue: &statusVal, Tags: statusTags,
	})

	// 每设备：风险等级 + SMART 计数 + kmsg 归属计数。
	for _, d := range res.Devices {
		base := map[string]string{"dev": d.Dev, "mode": res.Mode, "level": d.Level}
		if d.Reason != "" {
			base["reason"] = truncTag(d.Reason)
		}
		level := d.Level
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.risk", TsNs: now, StrValue: &level, Tags: cloneTags(base),
		})
		if d.SMART != nil {
			s := d.SMART
			src := map[string]string{"dev": d.Dev, "source": s.Source}
			metrics = append(metrics,
				&agent.Metric{Name: "disk_health.smart.reallocated_sector_ct", TsNs: now,
					NumValue: fptr(float64(s.Reallocated)), Tags: src},
				&agent.Metric{Name: "disk_health.smart.current_pending_sector", TsNs: now,
					NumValue: fptr(float64(s.Pending)), Tags: cloneTags(src)},
				&agent.Metric{Name: "disk_health.smart.offline_uncorrectable", TsNs: now,
					NumValue: fptr(float64(s.Uncorrectable)), Tags: cloneTags(src)},
			)
			// NVMe 专属项：来源不提供时不发（绝不拿 0 冒充读数）。
			if s.Source == "smartctl-nvme" || s.Source == "nvme-cli" {
				metrics = append(metrics,
					&agent.Metric{Name: "disk_health.smart.media_errors", TsNs: now,
						NumValue: fptr(float64(s.MediaErrors)), Tags: cloneTags(src)},
				)
				if s.PercentageUsed >= 0 {
					metrics = append(metrics, &agent.Metric{
						Name: "disk_health.smart.percentage_used", TsNs: now,
						NumValue: fptr(float64(s.PercentageUsed)), Tags: cloneTags(src),
					})
				}
			}
		} else if d.SMARTErr != "" {
			// SMART 不可达：把结构化原因显式上报（不静默降级）。
			metrics = append(metrics, &agent.Metric{
				Name: "disk_health.smart.unavailable", TsNs: now,
				StrValue: strPtr(truncTag(d.SMARTErr)),
				Tags:     map[string]string{"dev": d.Dev, "mode": res.Mode},
			})
		}
		if d.KmsgErrors > 0 || res.Kmsg.Available {
			metrics = append(metrics, &agent.Metric{
				Name: "disk_health.kmsg_io_errors", TsNs: now,
				NumValue: fptr(float64(d.KmsgErrors)),
				Tags:     map[string]string{"dev": d.Dev, "window": "kmsg-lookback"},
			})
		}
	}

	// 事件触发取证（issue #74）：每台触发设备一条状态（cooldown 抑制也发，
	// 冷却期的原始事件计数由既有 kmsg_io_errors / disk.smart 承载）。
	for _, fr := range res.Forensics {
		tags := map[string]string{"dev": fr.Dev, "trigger": fr.Trigger}
		if fr.Source != "" {
			tags["source"] = fr.Source
		}
		if len(fr.Reasons) > 0 {
			tags["reason"] = truncTag(strings.Join(fr.Reasons, "; "))
		}
		status := fr.Status
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.forensics.status", TsNs: now,
			StrValue: &status, Tags: tags,
		})
	}

	// 全局 kmsg 扫描覆盖度（下界语义）。
	if res.Kmsg.Available {
		kmsgTags := map[string]string{}
		if res.Kmsg.Truncated {
			kmsgTags["truncated"] = "true"
		}
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.kmsg.window_io_errors", TsNs: now,
			NumValue: fptr(float64(res.Kmsg.Total)), Tags: kmsgTags,
		})
		if len(res.Kmsg.Samples) > 0 {
			joined := strings.Join(res.Kmsg.Samples, " | ")
			metrics = append(metrics, &agent.Metric{
				Name: "disk_health.kmsg.samples", TsNs: now,
				StrValue: strPtr(truncTag(joined)),
			})
		}
	}

	// EDAC 内存纠错计数（issue #57）：按 mc 发计数（标签带 mc 与 dimm
	// 列表），驱动提供逐条计数时再发 dimm 级；源缺失显式 unavailable +
	// unsupported 质量标注（绝不发 0 计数冒充读数）。
	if res.EDAC.Available {
		for _, mc := range res.EDAC.MCs {
			tags := map[string]string{"mc": mc.ID}
			if len(mc.Dimms) > 0 {
				labels := make([]string, 0, len(mc.Dimms))
				for _, d := range mc.Dimms {
					labels = append(labels, d.Label)
				}
				tags["dimms"] = truncTag(strings.Join(labels, "+"))
			}
			metrics = append(metrics,
				&agent.Metric{Name: "disk_health.edac.ce_count", TsNs: now,
					NumValue: fptr(float64(mc.CE)), Tags: tags},
				&agent.Metric{Name: "disk_health.edac.ue_count", TsNs: now,
					NumValue: fptr(float64(mc.UE)), Tags: cloneTags(tags)},
			)
			for _, d := range mc.Dimms {
				if !d.HasCount {
					continue
				}
				dtags := map[string]string{"mc": mc.ID, "dimm": d.Label}
				metrics = append(metrics,
					&agent.Metric{Name: "disk_health.edac.ce_count", TsNs: now,
						NumValue: fptr(float64(d.CE)), Tags: dtags},
					&agent.Metric{Name: "disk_health.edac.ue_count", TsNs: now,
						NumValue: fptr(float64(d.UE)), Tags: cloneTags(dtags)},
				)
			}
		}
	} else {
		reason := res.EDAC.Reason
		if reason == "" {
			reason = "EDAC 源未采集"
		}
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.edac.unavailable", TsNs: now,
			StrValue: strPtr(truncTag(reason)),
			Tags:     map[string]string{"source": "edac", "quality": "unsupported"},
		})
	}

	// hwmon 温度/电压/风扇（issue #58）：按芯片名 + 传感器名标签；
	// 源缺失显式 unavailable + unsupported 标注（不伪造读数）。
	if res.Hwmon.Available {
		for _, chip := range res.Hwmon.Chips {
			for _, t := range chip.Temps {
				metrics = append(metrics, &agent.Metric{
					Name: "disk_health.hwmon.temp_c", TsNs: now,
					NumValue: fptr(float64(t.MilliC) / 1000),
					Tags:     map[string]string{"chip": chip.Name, "sensor": t.Label},
				})
			}
			for _, v := range chip.Ins {
				metrics = append(metrics, &agent.Metric{
					Name: "disk_health.hwmon.voltage_v", TsNs: now,
					NumValue: fptr(float64(v.Value) / 1000),
					Tags:     map[string]string{"chip": chip.Name, "sensor": v.Label},
				})
			}
			for _, f := range chip.Fans {
				metrics = append(metrics, &agent.Metric{
					Name: "disk_health.hwmon.fan_rpm", TsNs: now,
					NumValue: fptr(float64(f.Value)),
					Tags:     map[string]string{"chip": chip.Name, "sensor": f.Label},
				})
			}
		}
	} else {
		reason := res.Hwmon.Reason
		if reason == "" {
			reason = "hwmon 源未采集"
		}
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.hwmon.unavailable", TsNs: now,
			StrValue: strPtr(truncTag(reason)),
			Tags:     map[string]string{"source": "hwmon", "quality": "unsupported"},
		})
	}

	// 平台芯片温度越界（issue #58 判据 3）：无磁盘归属的芯片以
	// scope=platform 进 disk_health.risk（dev=芯片名，与磁盘条目可区分）。
	for _, p := range res.PlatformRisks {
		level := p.Level
		metrics = append(metrics, &agent.Metric{
			Name: "disk_health.risk", TsNs: now, StrValue: &level,
			Tags: map[string]string{
				"dev": p.Chip, "scope": "platform", "level": p.Level,
				"mode": res.Mode, "reason": truncTag(p.Reason),
			},
		})
	}

	return []*agent.MetricGroup{{Name: "disk_health", Metrics: metrics}}
}

func cloneTags(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func strPtr(s string) *string { return &s }
