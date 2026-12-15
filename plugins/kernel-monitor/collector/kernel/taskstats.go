package kernel

import (
	"encoding/binary"
	"fmt"
)

// taskstats 纯解析层（manage-agent#86）：struct taskstats 的 C ABI 布局表 +
// generic netlink 报文解析/构造。全部纯函数（夹具化单测与字典对账用），
// socket 编排在 delayacct_linux.go。
//
// struct taskstats 是版本化 C 结构（include/uapi/linux/taskstats.h，
// v6.6 = TASKSTATS_VERSION 14），x/sys 无封装、不能 cgo——按 LP64 System V
// ABI 规则手算成员偏移：成员依序放置、对齐向上取整（aligned(8) 属性在表里
// 以 align=8 表达）。偏移已用 clang（x86_64/arm64 LP64）offsetof 逐一核对
// （sizeof=432，cpu_delay_total=24 / freepages_delay_total=320 /
// thrashing_delay_total=336 / compact_delay_total=360 / wpcopy_delay_total=408
// / irq_delay_total=424），并有单测锚定。32 位主机布局不同 → 平台实现显式
// unsupported，不用错位数据。
const (
	// TASKSTATS_GENL_NAME generic netlink family 名（uapi）。
	taskstatsGenlName = "TASKSTATS"
	// TASKSTATS_CMD_GET user->kernel 请求命令。
	taskstatsCmdGet = 1
	// 命令属性（uapi enum）：本 collector 按 /proc 顶层 tgid 查询整组聚合
	//（ATTR_TGID 返回全线程组聚合，覆盖多线程进程的全部线程延时）。
	taskstatsCmdAttrPID  = 1
	taskstatsCmdAttrTGID = 2
	// 应答属性（uapi enum）。
	taskstatsTypePID      = 1
	taskstatsTypeTGID     = 2
	taskstatsTypeStats    = 3
	taskstatsTypeAggrPID  = 4
	taskstatsTypeAggrTGID = 5
	taskstatsTypeNULL     = 6 // nla_reserve_64bit 对齐填充属性
	// nlmsg / genl 固定类型。
	nlmsgTypeError = 2 // NLMSG_ERROR
	nlmsgTypeCtrl  = 0x10
	// nlAttrTypeFamilyID 是 CTRL_ATTR_FAMILY_ID。
	nlAttrTypeFamilyID = 1
)

// genl 报文定长头部（netlink 16 + genl 4）与属性流对齐。
const (
	nlMsgHdrLen  = 16
	genlHdrLen   = 4
	nlAttrHdrLen = 4
)

// tsField 描述 struct taskstats 一个成员的 C ABI（大小 + 对齐），镜像
// uapi/linux/taskstats.h v6.6 定义。
type tsField struct {
	name  string
	size  int
	align int
}

// taskstatsLayout 是 struct taskstats 的成员序列（v6.6，TASKSTATS_VERSION 14；
// 注释标注成员版本来源）。aligned(8) 属性 → align=8，其余按类型自然对齐。
var taskstatsLayout = []tsField{
	{"version", 2, 2},
	{"ac_exitcode", 4, 4},
	{"ac_flag", 1, 1},
	{"ac_nice", 1, 1},
	// v1 delay fields（u64 显式 aligned(8)）。
	{"cpu_count", 8, 8},
	{"cpu_delay_total", 8, 8},
	{"blkio_count", 8, 8},
	{"blkio_delay_total", 8, 8},
	{"swapin_count", 8, 8},
	{"swapin_delay_total", 8, 8},
	{"cpu_run_real_total", 8, 8},
	{"cpu_run_virtual_total", 8, 8},
	// basic accounting。
	{"ac_comm", 32, 1},
	{"ac_sched", 1, 8},
	{"ac_pad", 3, 1},
	{"ac_uid", 4, 8},
	{"ac_gid", 4, 4},
	{"ac_pid", 4, 4},
	{"ac_ppid", 4, 4},
	{"ac_btime", 4, 4},
	{"ac_etime", 8, 8},
	{"ac_utime", 8, 8},
	{"ac_stime", 8, 8},
	{"ac_minflt", 8, 8},
	{"ac_majflt", 8, 8},
	// extended accounting + io accounting。
	{"coremem", 8, 8},
	{"virtmem", 8, 8},
	{"hiwater_rss", 8, 8},
	{"hiwater_vm", 8, 8},
	{"read_char", 8, 8},
	{"write_char", 8, 8},
	{"read_syscalls", 8, 8},
	{"write_syscalls", 8, 8},
	{"read_bytes", 8, 8},
	{"write_bytes", 8, 8},
	{"cancelled_write_bytes", 8, 8},
	{"nvcsw", 8, 8},
	{"nivcsw", 8, 8},
	{"ac_utimescaled", 8, 8},
	{"ac_stimescaled", 8, 8},
	{"cpu_scaled_run_real_total", 8, 8},
	// v8 freepages / v9 thrashing。
	{"freepages_count", 8, 8},
	{"freepages_delay_total", 8, 8},
	{"thrashing_count", 8, 8},
	{"thrashing_delay_total", 8, 8},
	// v10 ac_btime64。
	{"ac_btime64", 8, 8},
	// v11 compact。
	{"compact_count", 8, 8},
	{"compact_delay_total", 8, 8},
	// v12 ac_tgid/ac_tgetime/ac_exe_*。
	{"ac_tgid", 4, 4},
	{"ac_tgetime", 8, 8},
	{"ac_exe_dev", 8, 8},
	{"ac_exe_inode", 8, 8},
	// v13 wpcopy / v14 irq。
	{"wpcopy_count", 8, 8},
	{"wpcopy_delay_total", 8, 8},
	{"irq_count", 8, 8},
	{"irq_delay_total", 8, 8},
}

// taskstatsOffsets 按成员序 + C ABI 对齐规则计算出的成员偏移表。
var taskstatsOffsets = computeTaskstatsOffsets()

// computeTaskstatsOffsets C ABI 成员放置：offset 向上取整到成员对齐，
// 然后占用 size 字节。
func computeTaskstatsOffsets() map[string]int {
	off := make(map[string]int, len(taskstatsLayout))
	cur := 0
	for _, f := range taskstatsLayout {
		if a := f.align; a > 1 {
			cur = ((cur + a - 1) / a) * a
		}
		off[f.name] = cur
		cur += f.size
	}
	return off
}

// TaskstatsErrno 是 genl 应答 NLMSG_ERROR 载荷里的内核错误码（typed，
// 便于调用方按 ENOENT 跳过查询间隙退出的任务）。
type TaskstatsErrno int32

func (e TaskstatsErrno) Error() string { return fmt.Sprintf("taskstats reply errno %d", e) }

// TaskDelayAccum 是单个任务的 8 资源延时累计（内核 *_delay_total，纳秒）。
type TaskDelayAccum struct {
	CPU       uint64
	Blkio     uint64
	Swapin    uint64
	Freepages uint64
	Thrashing uint64
	Compact   uint64
	Wpcopy    uint64
	IRQ       uint64
}

// TaskDelaySample 是一次快照中的单任务样本。
type TaskDelaySample struct {
	Pid   uint32
	Accum TaskDelayAccum
}

// parseTaskstatsPayload 解析 TASKSTATS_TYPE_STATS 属性载荷（struct taskstats
// 原始字节）为 8 资源累计。字段按偏移 + 载荷长度裁剪：老内核版本字段缺席
// → 该资源 0（不伪造也不越界读）；载荷不足以覆盖 v1 delay 字段 → 错误。
func parseTaskstatsPayload(payload []byte) (TaskDelayAccum, error) {
	if len(payload) < taskstatsOffsets["cpu_delay_total"]+8 {
		return TaskDelayAccum{}, fmt.Errorf("taskstats payload too short: %d bytes", len(payload))
	}
	var acc TaskDelayAccum
	read := func(field string) uint64 {
		off := taskstatsOffsets[field]
		if len(payload) < off+8 {
			return 0 // 老内核：该版本之后的字段缺席，不伪造
		}
		return binary.NativeEndian.Uint64(payload[off : off+8])
	}
	acc.CPU = read("cpu_delay_total")
	acc.Blkio = read("blkio_delay_total")
	acc.Swapin = read("swapin_delay_total")
	acc.Freepages = read("freepages_delay_total")
	acc.Thrashing = read("thrashing_delay_total")
	acc.Compact = read("compact_delay_total")
	acc.Wpcopy = read("wpcopy_delay_total")
	acc.IRQ = read("irq_delay_total")
	return acc, nil
}

// ParseTaskstatsReply 解析一段 genl 应答（可能含多条 nlmsg），提取全部
// taskstats 样本。STATS 属性与**同层**最近的 PID/TGID 属性配对（内核
// mk_reply 形态：AGGR_PID{ PID, STATS }）；任务退出等主动推送
// （TASKSTATS_CMD_NEW，同 AGGR 嵌套形态）一并解析——周期采集器以请求应答
// 为主、推送消息尽力消费。NLMSG_ERROR 非 0 错误码以 TaskstatsErrno 返回
// （ENOENT=查询间隙任务退出 → 调用方跳过）；未识别消息静默跳过。
func ParseTaskstatsReply(data []byte) ([]TaskDelaySample, error) {
	var out []TaskDelaySample
	pos := 0
	for pos+nlMsgHdrLen <= len(data) {
		nlLen := int(binary.NativeEndian.Uint32(data[pos : pos+4]))
		nlType := binary.NativeEndian.Uint16(data[pos+4 : pos+6])
		if nlLen < nlMsgHdrLen || pos+nlLen > len(data) {
			break // 长度异常：截断，不猜后续
		}
		msg := data[pos : pos+nlLen]
		pos += align4(nlLen)
		switch nlType {
		case nlmsgTypeError:
			if len(msg) >= nlMsgHdrLen+4 {
				errno := int32(binary.NativeEndian.Uint32(msg[nlMsgHdrLen : nlMsgHdrLen+4]))
				if errno != 0 {
					return out, TaskstatsErrno(errno)
				}
			}
		case nlmsgTypeCtrl:
			// ctrl 应答由 parseCtrlFamilyID 单独消费，此处跳过。
		default:
			samples, err := parseGenlAttrs(msg[nlMsgHdrLen+genlHdrLen:], 0)
			if err != nil {
				return out, err
			}
			out = append(out, samples...)
		}
	}
	return out, nil
}

// parseGenlAttrs 遍历 genl 属性流（4 字节对齐）：AGGR_PID/AGGR_TGID 递归
// 展开；PID/TGID 记录同层最近 id；STATS 解析并配对当前 id。
func parseGenlAttrs(data []byte, pid uint32) ([]TaskDelaySample, error) {
	var out []TaskDelaySample
	pos := 0
	for pos+nlAttrHdrLen <= len(data) {
		aLen := int(binary.NativeEndian.Uint16(data[pos : pos+2]))
		aType := binary.NativeEndian.Uint16(data[pos+2 : pos+4])
		if aLen < nlAttrHdrLen || pos+aLen > len(data) {
			break
		}
		payload := data[pos+nlAttrHdrLen : pos+aLen]
		pos += align4(aLen)
		switch aType {
		case taskstatsTypeAggrPID, taskstatsTypeAggrTGID:
			nested, err := parseGenlAttrs(payload, pid)
			if err != nil {
				return nil, err
			}
			out = append(out, nested...)
		case taskstatsTypePID, taskstatsTypeTGID:
			if len(payload) >= 4 {
				pid = binary.NativeEndian.Uint32(payload[:4])
			}
		case taskstatsTypeStats:
			acc, err := parseTaskstatsPayload(payload)
			if err != nil {
				return nil, err
			}
			out = append(out, TaskDelaySample{Pid: pid, Accum: acc})
		default:
			// TASKSTATS_TYPE_NULL / 未识别属性：跳过。
		}
	}
	return out, nil
}

// parseCtrlFamilyID 从 CTRL_CMD_GETFAMILY 应答提取 CTRL_ATTR_FAMILY_ID。
func parseCtrlFamilyID(data []byte) (uint16, error) {
	pos := nlMsgHdrLen + genlHdrLen
	for pos+nlAttrHdrLen <= len(data) {
		aLen := int(binary.NativeEndian.Uint16(data[pos : pos+2]))
		aType := binary.NativeEndian.Uint16(data[pos+2 : pos+4])
		if aLen < nlAttrHdrLen || pos+aLen > len(data) {
			break
		}
		payload := data[pos+nlAttrHdrLen : pos+aLen]
		pos += align4(aLen)
		if aType == nlAttrTypeFamilyID {
			if len(payload) >= 2 {
				return binary.NativeEndian.Uint16(payload[:2]), nil
			}
		}
	}
	return 0, fmt.Errorf("CTRL_ATTR_FAMILY_ID missing in ctrl reply")
}

// buildCtrlGetFamilyRequest 构造 CTRL_CMD_GETFAMILY("TASKSTATS") 查询报文
// （CTRL_CMD_GETFAMILY=3，genl ctrl family version=2）。
func buildCtrlGetFamilyRequest(seq uint32) []byte {
	name := append([]byte(taskstatsGenlName), 0) // NUL 结尾字符串属性
	body := append(genlHeader(3, 2), nlattr(2 /*CTRL_ATTR_FAMILY_NAME*/, name)...)
	return nlmsg(nlmsgTypeCtrl, nlmsgFlagRequest, seq, body)
}

// buildTaskstatsRequest 构造 TASKSTATS_CMD_GET（TASKSTATS_CMD_ATTR_TGID）
// 请求报文：按 tgid 查询整组聚合（内核 fill_tgid 汇总线程组全部线程延时，
// 覆盖多线程进程）。
func buildTaskstatsRequest(seq uint32, familyID uint16, tgid uint32) []byte {
	tgidBytes := make([]byte, 4)
	binary.NativeEndian.PutUint32(tgidBytes, tgid)
	body := append(genlHeader(taskstatsCmdGet, 1), nlattr(taskstatsCmdAttrTGID, tgidBytes)...)
	return nlmsg(familyID, nlmsgFlagRequest, seq, body)
}

// nlmsgFlagRequest 是 NLM_F_REQUEST。
const nlmsgFlagRequest = 0x1

// genlHeader 构造 genlmsghdr（Cmd/Version/Reserved）。
func genlHeader(cmd, version uint8) []byte {
	return []byte{cmd, version, 0, 0}
}

// nlattr 构造单个 netlink 属性（含 4 字节对齐补齐）。
func nlattr(attrType uint16, payload []byte) []byte {
	total := nlAttrHdrLen + len(payload)
	buf := make([]byte, align4(total))
	binary.NativeEndian.PutUint16(buf[0:2], uint16(total))
	binary.NativeEndian.PutUint16(buf[2:4], attrType)
	copy(buf[nlAttrHdrLen:], payload)
	return buf
}

// nlmsg 构造 netlink 报文（16 字节头 + 载荷）。
func nlmsg(msgType, flags uint16, seq uint32, body []byte) []byte {
	total := nlMsgHdrLen + len(body)
	buf := make([]byte, align4(total))
	binary.NativeEndian.PutUint32(buf[0:4], uint32(total))
	binary.NativeEndian.PutUint16(buf[4:6], msgType)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0) // PortID: 内核自动
	copy(buf[nlMsgHdrLen:], body)
	return buf
}

// align4 netlink 属性/消息流的 4 字节对齐。
func align4(n int) int {
	if r := n % 4; r != 0 {
		return n + 4 - r
	}
	return n
}
