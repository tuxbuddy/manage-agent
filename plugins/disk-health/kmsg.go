package main

import (
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// /dev/kmsg 兜底扫描（issue #44 第 4 条降级路径）：USB 桥接/RAID 后
// SMART 不可达时，内核侧唯一证据源是 kmsg 里的 I/O error 行。
//
// 有界性：
//   - 只读近 lookback 时长内的记录（按 kmsg 头部时间戳过滤，扫描从
//     缓冲区头开始、到追平为止——O_NONBLOCK 读到 EAGAIN 即当前末尾）；
//   - 记录数/字节数双上限（默认 65536 条 / 8MiB），触顶即 Truncated=true，
//     计数按下界上报并显式标注（绝不假装是完整计数）。
const (
	kmsgMaxRecords = 65536
	kmsgMaxBytes   = 8 << 20
	kmsgMaxSamples = 10
	kmsgSampleLen  = 200
	kmsgReadBuf    = 16 << 10
)

// kmsgIOErrorPats 是 issue 点名的两行（补一条 4.x 老内核形态）。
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
// uptime 同源的开机以来时钟）；上限常量见 kmsgMax*。
//
// 实现要点：必须用裸 syscall（O_NONBLOCK + syscall.Read），不能走
// os.File.Read——Go 运行时会把字符设备挂进 poller，Read 在「已追平、
// 无新消息」时阻塞等下一条内核消息而不是返回 EAGAIN，整轮采集会挂死
// （容器实测踩过：disk_health 卡在 kmsg 扫描直到被杀）。
func scanKmsg(cutoffUS int64) KmsgScan {
	fd, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return KmsgScan{
			ByDev:  map[string]int64{},
			Reason: "open /dev/kmsg: " + firstLine(err.Error()),
		}
	}
	defer syscall.Close(fd)
	return scanKmsgRead(cutoffUS, func(buf []byte) (int, error) {
		return syscall.Read(fd, buf)
	})
}

// scanKmsgRead 是扫描主循环（read 注入点，单测用假读端覆盖 EAGAIN
// 追平语义与上限截断）。
func scanKmsgRead(cutoffUS int64, read func([]byte) (int, error)) KmsgScan {
	scan := KmsgScan{ByDev: map[string]int64{}, Available: true}
	buf := make([]byte, kmsgReadBuf)
	var bytes int64
	for scan.Records < kmsgMaxRecords && bytes < kmsgMaxBytes {
		n, err := read(buf)
		if n > 0 {
			bytes += int64(n)
			scan.Records++
			scan.consume(string(buf[:n]), cutoffUS)
		}
		if err != nil {
			// EAGAIN = 已追平当前缓冲（O_NONBLOCK 语义）；其他错误显式标注。
			if isAgain(err) {
				break
			}
			if scan.Total == 0 && len(scan.Samples) == 0 {
				scan.Available = false
				scan.Reason = "read /dev/kmsg: " + firstLine(err.Error())
				return scan
			}
			scan.Truncated = true
			if scan.Reason == "" {
				scan.Reason = "read /dev/kmsg 中断: " + firstLine(err.Error())
			}
			break
		}
		if n == 0 {
			break
		}
	}
	if scan.Records >= kmsgMaxRecords || bytes >= kmsgMaxBytes {
		scan.Truncated = true
	}
	return scan
}

// consume 解析单条 kmsg 记录（"prio,seq,ts,flags;text"），按 cutoff 过滤、
// 匹配 I/O error 行并抽取设备名。
func (s *KmsgScan) consume(record string, cutoffUS int64) {
	// 一次 Read 可能含多条记录（以 \n 分隔），逐条处理。
	for _, line := range strings.Split(record, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		semi := strings.IndexByte(line, ';')
		if semi < 0 {
			continue
		}
		header, text := line[:semi], line[semi+1:]
		ts, ok := kmsgTimestamp(header)
		if !ok {
			continue
		}
		if cutoffUS > 0 && ts < cutoffUS {
			continue
		}
		if !isIOErrorLine(text) {
			continue
		}
		s.Total++
		dev := "unknown"
		if m := kmsgDevRe.FindStringSubmatch(text); m != nil {
			dev = m[1]
		}
		s.ByDev[dev]++
		if len(s.Samples) < kmsgMaxSamples {
			if len(text) > kmsgSampleLen {
				text = text[:kmsgSampleLen]
			}
			s.Samples = append(s.Samples, text)
		}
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

// kmsgTimestamp 解析 kmsg 头部时间戳（第 3 段，微秒）。
func kmsgTimestamp(header string) (int64, bool) {
	// prio,seq,timestamp[,flags]
	parts := strings.Split(header, ",")
	if len(parts) < 3 {
		return 0, false
	}
	ts, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return 0, false
	}
	return ts, true
}

// uptimeSeconds 读 /proc/uptime（秒）；失败返回 error（kmsg 窗口下界
// 退化为全缓冲计数并显式标注）。
func uptimeSeconds() (float64, error) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, os.ErrInvalid
	}
	return strconv.ParseFloat(fields[0], 64)
}

// isAgain 判断「非阻塞读已追平」类错误（EAGAIN/EWOULDBLOCK）。
func isAgain(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}
