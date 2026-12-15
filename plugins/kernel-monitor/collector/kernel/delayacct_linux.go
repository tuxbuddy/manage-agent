//go:build linux

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fetchDelayacctSamples 经 taskstats generic netlink 拉取当前全部任务的
// 累计快照：/proc 枚举 tgid（按序截断 maxTasks）→ NETLINK_GENERIC 查
// TASKSTATS family id → 逐 tgid 发 TASKSTATS_CMD_GET（ATTR_TGID）并解析应答。
// 每轮一个 socket（连接级状态最小化）；查询间隙退出的任务（ENOENT）跳过。
// 任务退出等主动推送（未订阅组播，正常不可达；若到达按 seq 不匹配跳过）。
func fetchDelayacctSamples(procRoot string, maxTasks int) ([]TaskDelaySample, error) {
	if unsafe.Sizeof(uintptr(0)) < 8 {
		// struct taskstats 布局表按 64 位 LP64 ABI 核算；32 位主机布局不同，
		// 不用错位数据。
		return nil, fmt.Errorf("taskstats layout only verified for 64-bit hosts")
	}
	tgids := listProcTGIDs(procRoot, maxTasks)
	if len(tgids) == 0 {
		return nil, fmt.Errorf("no runnable task found under %s", procRoot)
	}

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	// 收包超时防阻塞（内核对请求必然回复；超时说明环境异常）。
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO,
		&unix.Timeval{Sec: 2, Usec: 0}); err != nil {
		return nil, fmt.Errorf("set SO_RCVTIMEO: %w", err)
	}

	familyID, err := taskstatsFamilyID(fd)
	if err != nil {
		return nil, err
	}

	var out []TaskDelaySample
	buf := make([]byte, 16384)
	var seq uint32
	for _, tgid := range tgids {
		seq++
		req := buildTaskstatsRequest(seq, familyID, tgid)
		if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return nil, fmt.Errorf("netlink send: %w", err)
		}
		n, err := recvReply(fd, buf, seq)
		if err != nil {
			var eno TaskstatsErrno
			if errors.As(err, &eno) && eno == TaskstatsErrno(unix.ENOENT) {
				continue // 查询间隙退出：跳过
			}
			return nil, fmt.Errorf("netlink recv: %w", err)
		}
		samples, err := ParseTaskstatsReply(buf[:n])
		if err != nil {
			var eno TaskstatsErrno
			if errors.As(err, &eno) && eno == TaskstatsErrno(unix.ENOENT) {
				continue
			}
			return nil, fmt.Errorf("parse taskstats reply: %w", err)
		}
		out = append(out, samples...)
	}
	return out, nil
}

// taskstatsFamilyID 查询 TASKSTATS generic netlink family id（内核未编译
// CONFIG_TASKSTATS → family 不存在 → 上层 unsupported）。
func taskstatsFamilyID(fd int) (uint16, error) {
	const ctrlSeq = 1
	if err := unix.Sendto(fd, buildCtrlGetFamilyRequest(ctrlSeq), 0,
		&unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("netlink send ctrl: %w", err)
	}
	buf := make([]byte, 4096)
	n, err := recvReply(fd, buf, ctrlSeq)
	if err != nil {
		return 0, fmt.Errorf("netlink recv ctrl: %w", err)
	}
	id, err := parseCtrlFamilyID(buf[:n])
	if err != nil {
		return 0, fmt.Errorf("taskstats family not available: %w", err)
	}
	return id, nil
}

// recvReply 收包直到拿到指定 seq 的应答（期间到达的主动推送/ACK 跳过）。
func recvReply(fd int, buf []byte, wantSeq uint32) (int, error) {
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, err
		}
		if n < nlMsgHdrLen {
			continue
		}
		if binary.NativeEndian.Uint32(buf[8:12]) == wantSeq {
			return n, nil
		}
		// 非 target seq：ACK（错误码 0 的 NLMSG_ERROR）或 exit 推送——跳过；
		// 携带非零错误码的错误帧照常上抛。
		if binary.NativeEndian.Uint16(buf[4:6]) == nlmsgTypeError {
			errno := int32(binary.NativeEndian.Uint32(buf[nlMsgHdrLen : nlMsgHdrLen+4]))
			if errno != 0 {
				return 0, TaskstatsErrno(errno)
			}
		}
	}
}

// listProcTGIDs 枚举 /proc 顶层数字目录（tgid 列表，升序截断 maxTasks）。
func listProcTGIDs(procRoot string, maxTasks int) []uint32 {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var out []uint32
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			out = append(out, uint32(pid))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if maxTasks > 0 && len(out) > maxTasks {
		out = out[:maxTasks]
	}
	return out
}
