package profile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// perf 记录解析（可移植、可单测；perf_linux.go 调用）。
//
// perf_event_header：{ __u32 type; __u16 misc; __u16 size; }（8 字节 LE）。
// 本探针的 SampleType = IP|TID|CALLCHAIN|CPU，因此 sample 载荷布局：
//   ip(8) pid(4) tid(4) nr(8) ips[nr](8*n) cpu(4) res(4)
// pid 是进程 tgid（/proc/<pid>/maps 键，全机采样按它分组符号化），
// tid 是线程 id（管理-agent#84 按 PERF_SAMPLE_PID/TID 分组）。
// PERF_RECORD_LOST 载荷：id(8) lost(8)。

// perfRecordHeader 解析记录头。
type perfRecordHeader struct {
	Type uint32
	Misc uint16
	Size uint16
}

const (
	perfRecordSample = 9
	perfRecordLost   = 2
)

// parseHeader 解析 8 字节记录头；长度不足返回错误（显式暴露，不静默错位）。
func parseHeader(b []byte) (perfRecordHeader, error) {
	if len(b) < 8 {
		return perfRecordHeader{}, fmt.Errorf("perf record header truncated: %d bytes", len(b))
	}
	bo := hostByteOrder()
	return perfRecordHeader{
		Type: bo.Uint32(b[0:4]),
		Misc: bo.Uint16(b[4:6]),
		Size: bo.Uint16(b[6:8]),
	}, nil
}

// parseSample 解析 PERF_RECORD_SAMPLE 载荷（header 之后的部分）。
// nr 超出载荷长度立即报错（恶意/损坏数据不得造成越界读）。
func parseSample(payload []byte) (Sample, error) {
	bo := hostByteOrder()
	if len(payload) < 24 {
		return Sample{}, fmt.Errorf("sample payload too short: %d", len(payload))
	}
	off := 0
	ip := bo.Uint64(payload[off : off+8])
	off += 8
	pid := bo.Uint32(payload[off : off+4])
	off += 4
	tid := bo.Uint32(payload[off : off+4])
	off += 4
	nr := bo.Uint64(payload[off : off+8])
	off += 8
	if nr > uint64(len(payload)-off)/8+1 {
		return Sample{}, fmt.Errorf("callchain nr %d exceeds payload %d", nr, len(payload)-off+8)
	}
	ips := make([]uint64, 0, nr)
	ips = append(ips, ip) // PERF_SAMPLE_IP 是调用链第一帧
	for i := uint64(0); i < nr; i++ {
		if off+8 > len(payload) {
			return Sample{}, fmt.Errorf("callchain truncated at frame %d", i)
		}
		ips = append(ips, bo.Uint64(payload[off:off+8]))
		off += 8
	}
	return Sample{PID: pid, TID: tid, IPs: ips}, nil
}

// parseLost 解析 PERF_RECORD_LOST 载荷，返回丢失数。
func parseLost(payload []byte) (uint64, error) {
	bo := hostByteOrder()
	if len(payload) < 16 {
		return 0, fmt.Errorf("lost payload too short: %d", len(payload))
	}
	return bo.Uint64(payload[8:16]), nil
}

// hostByteOrder 返回宿主字节序。
func hostByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}

// ---- cgroup 过滤路径解析（-profile-cgroup；可移植、可单测） ----

// resolveCgroupDir 把 -profile-cgroup 参数规范化为 cgroup 目录绝对路径：
//   - 相对路径按 cgroup v2 统一层级 /sys/fs/cgroup 解析（挂载点不同的
//     节点请传绝对路径）；
//   - 已存在的目录原样返回；
//   - 误传 cgroup 控制文件（.../cgroup）时取其所在目录——perf_event_open
//     的 PERF_FLAG_PID_CGROUP 明确要求目录 fd（man perf_event_open）；
//   - 其余情况（cgroupfs 未挂载、路径不存在/不是目录）返回以
//     "cgroup filter unsupported" 开头的结构化错误，调用方不回退全机采样。
func resolveCgroupDir(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("cgroup filter unsupported: empty cgroup path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join("/sys/fs/cgroup", p)
	}
	p = filepath.Clean(p)
	fi, err := os.Stat(p)
	switch {
	case err == nil && fi.IsDir():
		return p, nil
	case err == nil && filepath.Base(p) == "cgroup":
		// 控制文件 → 所在 cgroup 目录。
		return filepath.Dir(p), nil
	case err == nil:
		return "", fmt.Errorf("cgroup filter unsupported: %s is not a cgroup directory", p)
	default:
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("cgroup filter unsupported: %s not found (cgroup fs unavailable or wrong path): %w", p, err)
		}
		return "", fmt.Errorf("cgroup filter unsupported: stat %s: %w", p, err)
	}
}
