// Package kmsg 是 /dev/kmsg 的共享有界读取器（manage-agent#89）：把
// disk-health 裸 syscall reader（issue #44 kmsg 兜底）泛化为逐行回调形态，
// 供 kmsg-monitor（规则引擎）与 disk-health（I/O error 兜底）共用。
//
// 必须用裸 syscall（O_NONBLOCK + syscall.Read），不能走 os.File.Read——
// Go 运行时会把字符设备挂进 poller，Read 在「已追平、无新消息」时阻塞等
// 下一条内核消息而不是返回 EAGAIN，整轮采集会挂死（容器实测踩过：
// disk_health 卡在 kmsg 扫描直到被杀）。本包是这一纪律的唯一落点。
//
// 有界性（照搬 disk-health 原纪律，上限可经 Options 覆盖）：
//   - 只读近 cutoff 时长内的记录（按 kmsg 头部时间戳过滤，扫描从缓冲区头
//     开始、到追平为止——O_NONBLOCK 读到 EAGAIN 即当前末尾）；
//   - 记录数/字节数双上限（默认 65536 条 / 8MiB），触顶即 Truncated=true，
//     计数按下界上报并显式标注（绝不假装是完整计数）。
//
// 职责边界：本包只产出扫描「事实」（打开成败、实际记录/字节、截断、
// 追平前的读错误），把事实分类成「源不可用 / 截断」的语义由调用方按自身
// 口径决定（disk-health 以「是否已有命中」判，kmsg-monitor 以连续失败轮数
// 判）——分类留在调用方才能保持各自行为逐字节等价。
package kmsg

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// 有界上限缺省值（Options 零值字段回落到此）。
const (
	// MaxRecords 单轮记录数上限（按 read 次数计，观测覆盖度）。
	MaxRecords = 65536
	// MaxBytes 单轮字节上限（8MiB）。
	MaxBytes = 8 << 20
	// ReadBuf 单次 read 缓冲大小。
	ReadBuf = 16 << 10
)

// Options 是单轮扫描的有界参数（零值字段回落到包内缺省）。
type Options struct {
	MaxRecords int // 记录数上限（0 → MaxRecords）
	MaxBytes   int // 字节数上限（0 → MaxBytes）
	ReadBuf    int // read 缓冲大小（0 → ReadBuf）
}

func (o Options) withDefaults() Options {
	if o.MaxRecords <= 0 {
		o.MaxRecords = MaxRecords
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = MaxBytes
	}
	if o.ReadBuf <= 0 {
		o.ReadBuf = ReadBuf
	}
	return o
}

// Record 是一条已解析的 kmsg 记录（"prio,seq,ts,flags;text"）。
type Record struct {
	// TimestampUS 是头部时间戳（微秒；与 /proc/uptime 同源的开机以来时钟）。
	TimestampUS int64
	// Text 是 ';' 之后的正文（原始未截断；样本截断纪律在调用方）。
	Text string
}

// Result 是一次扫描的事实集合（不含「不可用/截断」语义分类，见包注释）。
type Result struct {
	// Opened 表示 path 是否成功打开（false 时 Reason 为打开失败原因）。
	Opened bool
	// Reason 是打开失败原因（"open <path>: <错误>"）。
	Reason string
	// Records 是实际读到的记录数（按 read 次数计，观测覆盖度，下界语义）。
	Records int64
	// Bytes 是实际读到的字节数（下界语义）。
	Bytes int64
	// Truncated 表示触达记录/字节上限（计数按下界如实标注）。
	Truncated bool
	// ReadErr 是追平前的读错误（EAGAIN 除外）的错误文本首行；"" 表示无。
	// 发生在已有数据之后的错误由调用方决定按中断还是不可用处理。
	ReadErr string
}

// Scan 打开 path（裸 syscall，O_RDONLY|O_NONBLOCK），从缓冲区头读至追平
// （EAGAIN），逐条回调 fn（cutoffUS 过滤；fn 不得为 nil）。
//
// path 打开失败（容器/权限/dmesg_restrict）时返回 Opened=false + Reason，
// 不重试不空转。
func Scan(path string, cutoffUS int64, opts Options, fn func(Record)) Result {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Result{
			Reason: "open " + path + ": " + firstLine(err.Error()),
		}
	}
	defer syscall.Close(fd)
	return ScanRead(cutoffUS, opts, func(buf []byte) (int, error) {
		return syscall.Read(fd, buf)
	}, fn)
}

// ScanRead 是扫描主循环（read 注入点，单测用假读端覆盖 EAGAIN 追平语义
// 与上限截断；Scan 打开成功后也走这里）。
func ScanRead(cutoffUS int64, opts Options, read func([]byte) (int, error), fn func(Record)) Result {
	o := opts.withDefaults()
	var res Result
	res.Opened = true
	buf := make([]byte, o.ReadBuf)
	var bytes int64
	for res.Records < int64(o.MaxRecords) && bytes < int64(o.MaxBytes) {
		n, err := read(buf)
		if n > 0 {
			res.Bytes += int64(n)
			res.Records++
			consumeChunk(string(buf[:n]), cutoffUS, fn)
		}
		if err != nil {
			// EAGAIN = 已追平当前缓冲（O_NONBLOCK 语义）；其他错误如实
			// 记录并停止（分类交调用方）。
			if isAgain(err) {
				break
			}
			res.ReadErr = firstLine(err.Error())
			break
		}
		if n == 0 {
			break
		}
	}
	if res.Records >= int64(o.MaxRecords) || res.Bytes >= int64(o.MaxBytes) {
		res.Truncated = true
	}
	return res
}

// consumeChunk 处理一次 read 的原始数据（一次 Read 可能含多条记录，以
// \n 分隔），逐条解析头部、按 cutoff 过滤后回调 fn。
func consumeChunk(chunk string, cutoffUS int64, fn func(Record)) {
	for _, line := range strings.Split(chunk, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rec, ok := ParseRecord(line)
		if !ok {
			continue
		}
		if cutoffUS > 0 && rec.TimestampUS < cutoffUS {
			continue
		}
		fn(rec)
	}
}

// ParseRecord 解析单条 kmsg 记录行（"prio,seq,ts[,flags];text"）；
// 无 ';' 或时间戳不可解析的行拒绝（ok=false）。
func ParseRecord(line string) (Record, bool) {
	semi := strings.IndexByte(line, ';')
	if semi < 0 {
		return Record{}, false
	}
	header, text := line[:semi], line[semi+1:]
	ts, ok := ParseTimestamp(header)
	if !ok {
		return Record{}, false
	}
	return Record{TimestampUS: ts, Text: text}, true
}

// ParseTimestamp 解析 kmsg 头部时间戳（第 3 段，微秒）：
// 头部形如 "prio,seq,timestamp[,flags]"；缺段/非数字拒绝。
func ParseTimestamp(header string) (int64, bool) {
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

// UptimeSeconds 读 /proc/uptime（秒；与 kmsg 头部时间戳同源的开机以来
// 时钟）。失败返回 error（调用方把 kmsg 窗口下界退化为全缓冲计数并显式
// 标注——宁可多计也不漏）。
func UptimeSeconds() (float64, error) {
	// 注：os.ReadFile 走 poller 没问题（procfs 普通语义），只有 /dev/kmsg
	// 字符设备必须裸 syscall。
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, syscall.EINVAL
	}
	return strconv.ParseFloat(fields[0], 64)
}

// isAgain 判断「非阻塞读已追平」类错误（EAGAIN/EWOULDBLOCK）。
func isAgain(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}

// firstLine 取错误文本首行（结构化 reason 不带堆栈）。
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
