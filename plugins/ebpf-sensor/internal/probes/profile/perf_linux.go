//go:build linux

package profile

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// perfSampler 是 StackSink 的生产实现：每 CPU 一个 cpu-clock perf_event
// （PERF_SAMPLE_IP|TID|CALLCHAIN|CPU），mmap 环缓冲 + poll 排空。
// Close 关闭全部 fd 与映射（perf_event 无内核持久对象，fd 关闭即完全卸载）。
//
// 控制页经 unix.PerfEventMmapPage 视图访问（Data_head @1024 内核写 /
// Data_tail @1032 用户写，ABI 保证）；数据区自页边界起、大小 perfPages×页。
type perfSampler struct {
	mu        sync.Mutex
	freq      int
	pid       int
	cgroupDir string   // cgroup 过滤目录（空 = 按 pid/全机）
	cgroupF   *os.File // cgroup 目录 fd 持有者（PERF_FLAG_PID_CGROUP）
	fds       []int
	rings     []*perfRing
	samples   chan Sample
	lost      uint64 // 内核 PERF_RECORD_LOST 累计
	dropped   uint64 // 用户态消费不过来的丢弃累计
	cpus      int
	done      chan struct{}
	closeOnce sync.Once
}

type perfRing struct {
	base   []byte                  // 映射起始（含控制页）
	page   *unix.PerfEventMmapPage // 控制页视图
	data   []byte                  // 数据区（自页边界起）
	myTail uint64                  // 本进程读位置（单 poll goroutine 独占）
}

const (
	perfPages       = 64 // 每环数据页数（256KiB/CPU）
	perfSampleCapNR = 64 // 单样本调用链帧数上限（防畸形超长样本）
)

// newPerfSampler 打开每 CPU cpu-clock 采样事件，三种范围（互斥语义见 profile.go）：
//   - pid=-1 且 cgroup 为空：全机；
//   - pid>0：指定任务；
//   - cgroup 非空：cgroup 子树（perf_event_open 以 PERF_FLAG_PID_CGROUP 打开，
//     cgroup 目录 fd 经 pid 参数传入——man perf_event_open 明确要求目录 fd；
//     cgroupfs 不可用/路径非法 → 结构化 "cgroup filter unsupported" 错误，
//     不回退全机采样（绝不静默扩大采集范围）。
func newPerfSampler(freq, pid int, cgroup string) (StackSink, error) {
	if freq <= 0 {
		freq = MaxFreq
	}
	ncpu := runtime.NumCPU()
	if ncpu <= 0 {
		ncpu = 1
	}
	s := &perfSampler{
		freq:    freq,
		pid:     pid,
		samples: make(chan Sample, sampleBufferCap),
		done:    make(chan struct{}),
	}
	if cgroup != "" {
		dir, err := resolveCgroupDir(cgroup)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(dir)
		if err != nil {
			return nil, fmt.Errorf("cgroup filter unsupported: open %s: %w", dir, err)
		}
		s.cgroupDir = dir
		s.cgroupF = f
	}
	sampleType := unix.PERF_SAMPLE_IP | unix.PERF_SAMPLE_TID | unix.PERF_SAMPLE_CALLCHAIN | unix.PERF_SAMPLE_CPU

	for cpu := 0; cpu < ncpu; cpu++ {
		attr := unix.PerfEventAttr{
			Type:        uint32(unix.PERF_TYPE_SOFTWARE),
			Config:      uint64(unix.PERF_COUNT_SW_CPU_CLOCK),
			Sample:      uint64(freq), // PerfBitFreq 置位时为频率（Hz）
			Sample_type: uint64(sampleType),
			Bits:        unix.PerfBitDisabled | unix.PerfBitFreq,
			Wakeup:      256, // wakeup_events：攒 256 条唤醒一次
			Size:        uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		}
		var fd int
		var err error
		if s.cgroupF != nil {
			// PERF_FLAG_PID_CGROUP：cgroup 目录 fd 顶替 pid 参数，仅采该子树。
			fd, err = unix.PerfEventOpen(&attr, int(s.cgroupF.Fd()), cpu, -1, unix.PERF_FLAG_PID_CGROUP)
		} else {
			fd, err = unix.PerfEventOpen(&attr, pid, cpu, -1, 0)
		}
		if err != nil {
			s.Close()
			if s.cgroupDir != "" {
				return nil, fmt.Errorf("perf_event_open(cgroup=%s, cpu=%d, freq=%d): %w", s.cgroupDir, cpu, freq, err)
			}
			return nil, fmt.Errorf("perf_event_open(cpu=%d, freq=%d): %w", cpu, freq, err)
		}
		s.fds = append(s.fds, fd)
		ring, err := mmapRing(fd)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("mmap ring(cpu=%d): %w", cpu, err)
		}
		s.rings = append(s.rings, ring)
		s.cpus++
	}
	for _, fd := range s.fds {
		if err := ioctlEnable(fd); err != nil {
			s.Close()
			return nil, fmt.Errorf("ioctl ENABLE: %w", err)
		}
	}
	go s.pollLoop()
	return s, nil
}

// ioctlEnable 启用 perf_event（PERF_EVENT_IOC_ENABLE，arg=0）。
func ioctlEnable(fd int) error {
	_, _, errno := syscall.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.PERF_EVENT_IOC_ENABLE), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// mmapRing 为 fd 建立 perf 环缓冲映射。
func mmapRing(fd int) (*perfRing, error) {
	pageSize := os.Getpagesize()
	total := pageSize * (1 + perfPages)
	buf, err := unix.Mmap(fd, 0, total, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	return &perfRing{
		base: buf,
		page: (*unix.PerfEventMmapPage)(unsafe.Pointer(&buf[0])),
		data: buf[pageSize:],
	}, nil
}

// writeTail 把读位置写回控制页（内核据此回收缓冲空间）。
func (r *perfRing) writeTail(v uint64) {
	r.myTail = v
	r.page.Data_tail = v
}

// drain 排空单个环缓冲（单次有界 perfPages 条，防繁忙循环独占 CPU）。
// 调用方单 goroutine 串行访问各环，无锁。
func (s *perfSampler) drain(r *perfRing) {
	head := r.page.Data_head
	tail := r.myTail
	if head <= tail {
		return
	}
	read := 0
	for read < perfPages && tail < head {
		off := int(tail % uint64(len(r.data)))
		if off+8 > len(r.data) {
			// 记录头跨界：环绕读取。
			var hdrBuf [8]byte
			first := len(r.data) - off
			copy(hdrBuf[:], r.data[off:])
			copy(hdrBuf[first:], r.data[:8-first])
			hdr, err := parseHeader(hdrBuf[:])
			if err != nil || int(hdr.Size) < 8 || int(hdr.Size) > len(r.data) {
				tail = head // 数据损坏：放弃本环
				break
			}
			size := int(hdr.Size)
			rec := make([]byte, size)
			copy(rec, r.data[off:])
			copy(rec[first:], r.data[:size-first])
			s.handleRecord(hdr, rec[8:])
			tail += uint64(size)
			read++
			continue
		}
		hdr, err := parseHeader(r.data[off : off+8])
		if err != nil || int(hdr.Size) < 8 || int(hdr.Size) > len(r.data) {
			tail = head // 数据损坏：放弃本环
			break
		}
		size := int(hdr.Size)
		var rec []byte
		if off+size <= len(r.data) {
			rec = r.data[off : off+size]
		} else {
			rec = make([]byte, size)
			first := len(r.data) - off
			copy(rec, r.data[off:])
			copy(rec[first:], r.data[:size-first])
		}
		s.handleRecord(hdr, rec[8:])
		tail += uint64(size)
		read++
	}
	r.writeTail(tail)
}

func (s *perfSampler) handleRecord(hdr perfRecordHeader, payload []byte) {
	switch hdr.Type {
	case perfRecordSample:
		smp, err := parseSample(payload)
		if err != nil {
			s.mu.Lock()
			s.dropped++
			s.mu.Unlock()
			return
		}
		if len(smp.IPs) > perfSampleCapNR {
			smp.IPs = smp.IPs[:perfSampleCapNR]
		}
		select {
		case s.samples <- smp:
		default:
			s.mu.Lock()
			s.dropped++ // 用户态消费不过来：计数丢弃（如实上报）
			s.mu.Unlock()
		}
	case perfRecordLost:
		if n, err := parseLost(payload); err == nil {
			s.mu.Lock()
			s.lost += n
			s.mu.Unlock()
		}
	}
}

func (s *perfSampler) pollLoop() {
	defer close(s.samples)
	fds := make([]unix.PollFd, 0, len(s.fds))
	for _, fd := range s.fds {
		fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	for {
		select {
		case <-s.done:
			return
		default:
		}
		// 200ms 轮询：兼顾时效与关停响应。
		if _, err := unix.Poll(fds, 200); err != nil && err != syscall.EINTR {
			return
		}
		s.mu.Lock()
		rings := append([]*perfRing(nil), s.rings...)
		s.mu.Unlock()
		for _, r := range rings {
			s.drain(r)
		}
	}
}

// Samples 实现 StackSink。
func (s *perfSampler) Samples() <-chan Sample { return s.samples }

// LostTotal 实现 StackSink（内核 LOST + 用户态丢弃）。
func (s *perfSampler) LostTotal() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lost + s.dropped
}

// CPUs 实现 StackSink。
func (s *perfSampler) CPUs() int { return s.cpus }

// Close 实现 StackSink（幂等）：关停 poll、关闭事件、解除映射。
func (s *perfSampler) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		close(s.done)
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, fd := range s.fds {
			if err := unix.Close(fd); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		s.fds = nil
		for _, r := range s.rings {
			if err := unix.Munmap(r.base); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		s.rings = nil
		if s.cgroupF != nil {
			if err := s.cgroupF.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			s.cgroupF = nil
		}
	})
	return firstErr
}
