package main

import (
	"regexp"
	"strings"

	"github.com/tuxbuddy/manage-agent/plugins/sdk/kmsg"
)

// /dev/kmsg 兜底扫描（issue #44 第 4 条降级路径）：USB 桥接/RAID 后
// SMART 不可达时，内核侧唯一证据源是 kmsg 里的 I/O error 行。
//
// 读取器（裸 syscall O_NONBLOCK + 有界纪律：lookback 时间窗 / 65536 条 /
// 8MiB / 截断如实计数，以及「不能走 os.File——Go poller 会把字符设备挂进
// poller 导致已追平时阻塞等新消息」的坑位说明）自 issue #89 起抽到共享包
// plugins/sdk/kmsg，本插件与 kmsg-monitor 共用；本文件只保留 disk-health
// 的领域逻辑（I/O error 行匹配、设备名归属）与 KmsgScan 的历史分类口径。
//
// 有界性：
//   - 只读近 lookback 时长内的记录（按 kmsg 头部时间戳过滤，扫描从
//     缓冲区头开始、到追平为止——O_NONBLOCK 读到 EAGAIN 即当前末尾）；
//   - 记录数/字节数双上限（默认 65536 条 / 8MiB），触顶即 Truncated=true，
//     计数按下界上报并显式标注（绝不假装是完整计数）；
//   - 样本 ≤kmsgMaxSamples 条、单条截断到 kmsgSampleLen（产物不膨胀）。
const (
	kmsgDevPath = "/dev/kmsg"

	// 扫描上限与共享读取器缺省一致（别名保留历史名称，供单测与调参引用）。
	kmsgMaxRecords = kmsg.MaxRecords
	kmsgMaxBytes   = kmsg.MaxBytes
	kmsgReadBuf    = kmsg.ReadBuf

	kmsgMaxSamples = 10
	kmsgSampleLen  = 200
)

// kmsgIOErrorPats 是 issue 点名的两行（补一条 4.x 老内核形态）。
// 边界：块层 I/O error 归 disk-health（本插件）；kmsg-monitor（#89）的
// 通用内核错误规则集明确排除这三行，避免同一事件两条路重复上报。
var kmsgIOErrorPats = []string{
	"blk_update_request: I/O error",
	"Buffer I/O error",
	"end_request: I/O error",
}

// kmsgDevRe 从错误行提取设备名：
//
//	"blk_update_request: I/O error, dev sda, sector …"
//	"Buffer I/O error on dev sda1, logical block …"
var kmsgDevRe = regexp.MustCompile(`dev ([A-Za-z0-9]+)`)

// KmsgScan 是一次 kmsg 扫描结果。
type KmsgScan struct {
	Available bool             // /dev/kmsg 可读
	Reason    string           // 不可用原因（Available=false 时非空）
	Truncated bool             // 触达扫描上限（计数是下界）
	Total     int64            // 窗口内 I/O 错误行总数
	ByDev     map[string]int64 // 设备名 → 行数（未识别设备归 "unknown"）
	Samples   []string         // 有界样本（≤kmsgMaxSamples，单条截断）
	Records   int64            // 实际扫描的记录数（观测覆盖度）
}

// scanKmsg 扫描 /dev/kmsg：cutoffUS 为 kmsg 时间戳下界（微秒，与 /proc/
// uptime 同源的开机以来时钟）；上限取共享包缺省（见 kmsgMax*）。
func scanKmsg(cutoffUS int64) KmsgScan {
	scan := KmsgScan{ByDev: map[string]int64{}}
	res := kmsg.Scan(kmsgDevPath, cutoffUS, kmsg.Options{}, scan.scanRecord)
	if !res.Opened {
		// 打不开（容器/权限/dmesg_restrict）：源不可用 + 结构化原因，
		// 不重试不空转。
		scan.Reason = res.Reason
		return scan
	}
	scan.Available = true
	scan.applyScanFacts(res)
	return scan
}

// scanKmsgRead 是扫描主循环（read 注入点，单测用假读端覆盖 EAGAIN
// 追平语义与上限截断；打开成功后的共享路径）。
func scanKmsgRead(cutoffUS int64, read func([]byte) (int, error)) KmsgScan {
	scan := KmsgScan{ByDev: map[string]int64{}, Available: true}
	res := kmsg.ScanRead(cutoffUS, kmsg.Options{}, read, scan.scanRecord)
	scan.applyScanFacts(res)
	return scan
}

// applyScanFacts 把共享读取器的扫描事实按 disk-health 历史口径并入
// KmsgScan（调用前 Available 已置 true、ByDev 已建）：
//   - 追平前的读错误且窗口内零命中（无 I/O error 行、无样本）→
//     Available=false + 原因（读错误先于任何命中视为源坏，历史口径）；
//   - 追平前的读错误但已有命中 → Truncated=true + 中断原因；
//   - 记录/字节上限触顶 → Truncated=true（计数按下界如实标注）。
func (s *KmsgScan) applyScanFacts(res kmsg.Result) {
	s.Records = res.Records
	if res.ReadErr != "" {
		if s.Total == 0 && len(s.Samples) == 0 {
			s.Available = false
			s.Reason = "read " + kmsgDevPath + ": " + res.ReadErr
			return
		}
		s.Truncated = true
		if s.Reason == "" {
			s.Reason = "read " + kmsgDevPath + " 中断: " + res.ReadErr
		}
	}
	if res.Truncated {
		s.Truncated = true
	}
}

// consume 处理一次读到的原始数据（"prio,seq,ts,flags;text"，一次 Read
// 可能含多条记录、以 \n 分隔），按 cutoff 过滤、匹配 I/O error 行并抽取
// 设备名。生产路径由共享读取器逐行回调 scanRecord；此方法保留纯函数
// 形态供单测直测。
func (s *KmsgScan) consume(record string, cutoffUS int64) {
	for _, line := range strings.Split(record, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rec, ok := kmsg.ParseRecord(line)
		if !ok {
			continue
		}
		if cutoffUS > 0 && rec.TimestampUS < cutoffUS {
			continue
		}
		s.scanRecord(rec)
	}
}

// scanRecord 匹配单条记录：I/O error 行计数、按设备归属、样本有界。
func (s *KmsgScan) scanRecord(rec kmsg.Record) {
	if !isIOErrorLine(rec.Text) {
		return
	}
	s.Total++
	dev := "unknown"
	if m := kmsgDevRe.FindStringSubmatch(rec.Text); m != nil {
		dev = m[1]
	}
	s.ByDev[dev]++
	if len(s.Samples) < kmsgMaxSamples {
		text := rec.Text
		if len(text) > kmsgSampleLen {
			text = text[:kmsgSampleLen]
		}
		s.Samples = append(s.Samples, text)
	}
}

// isIOErrorLine 匹配 issue 点名的内核 I/O 错误行。
func isIOErrorLine(text string) bool {
	for _, p := range kmsgIOErrorPats {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// kmsgTimestamp 解析 kmsg 头部时间戳（第 3 段，微秒）；解析实现在共享包
//（kmsg.ParseTimestamp），别名保留供单测对账。
func kmsgTimestamp(header string) (int64, bool) {
	return kmsg.ParseTimestamp(header)
}

// uptimeSeconds 读 /proc/uptime（秒；与 kmsg 头部时间戳同源时钟）；失败
// 返回 error（kmsg 窗口下界退化为全缓冲计数并显式标注）。实现落在共享包
//（kmsg.UptimeSeconds）。
func uptimeSeconds() (float64, error) {
	return kmsg.UptimeSeconds()
}
