//go:build linux

package net

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
)

// Linux rtnetlink 常量（避免引入 x/sys 依赖）。
const (
	rtmGetQdisc     = 38
	nlmsgError      = 2
	nlmsgDone       = 3
	nlmFRequest     = 0x01
	nlmFDump        = 0x300
	netlinkRoute    = 0
	qdiscRecvBuffer = 64 * 1024
)

// ReadQdiscStats 通过 rtnetlink RTM_GETQDISC dump 读取当前 netns 的
// qdisc 统计（与 tc 同源；Linux 无 qdisc 统计的 sysfs 文件）。
func ReadQdiscStats() ([]QdiscStats, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlinkRoute)
	if err != nil {
		return nil, fmt.Errorf("open rtnetlink socket: %w", err)
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return nil, fmt.Errorf("bind rtnetlink socket: %w", err)
	}

	// nlmsghdr(16) + tcmsg(20)：RTM_GETQDISC dump 请求。
	req := make([]byte, 16+tcMessageLen)
	binary.LittleEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:6], rtmGetQdisc)
	binary.LittleEndian.PutUint16(req[6:8], nlmFRequest|nlmFDump)
	binary.LittleEndian.PutUint32(req[8:12], 1) // seq
	if err := syscall.Sendto(fd, req, 0, sa); err != nil {
		return nil, fmt.Errorf("send RTM_GETQDISC dump: %w", err)
	}

	netdevNames, err := readNetdevNames()
	if err != nil {
		return nil, err
	}

	var stats []QdiscStats
	buf := make([]byte, qdiscRecvBuffer)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("recv qdisc dump: %w", err)
		}
		if n == 0 {
			break
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("parse qdisc netlink messages: %w", err)
		}
		done := false
		for i := range msgs {
			switch msgs[i].Header.Type {
			case nlmsgDone:
				done = true
			case nlmsgError:
				if len(msgs[i].Data) < 4 {
					return nil, fmt.Errorf("truncated netlink error message")
				}
				errno := int32(binary.LittleEndian.Uint32(msgs[i].Data[0:4]))
				if errno != 0 {
					return nil, fmt.Errorf("qdisc netlink dump failed: %w", syscall.Errno(-errno))
				}
			case rtmNewQdisc:
				stat, err := decodeQdiscMessage(msgs[i].Data, netdevNames)
				if err != nil {
					return nil, err
				}
				stats = append(stats, stat)
			}
		}
		if done {
			break
		}
	}
	return stats, nil
}

// readNetdevNames 建立 ifindex → 网卡名的映射（qdisc 消息只带 ifindex）。
func readNetdevNames() (map[int]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	names := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		names[iface.Index] = iface.Name
	}
	return names, nil
}
