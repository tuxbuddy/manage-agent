package budget

import (
	"golang.org/x/sys/unix"
)

// MemlockStatus 是 RLIMIT_MEMLOCK 调整前后的快照（#14：报告而非隐瞒）。
type MemlockStatus struct {
	BeforeCur, BeforeMax uint64
	AfterCur, AfterMax   uint64
	Raised               bool
}

// RaiseMemlock 尝试把 RLIMIT_MEMLOCK 提升到无穷（内核 ≥5.11 下 BPF 内存
// 改由 CAP_BPF 管理，memlock 不再是必要条件；老内核（≤5.10）需要它才能
// 加载常规规模的 map）。失败（无 CAP_SYS_RESOURCE 等）不视为致命：返回
// 当前快照与错误，调用方记录 budget.status 后继续（加载失败另有降级）。
func RaiseMemlock() (MemlockStatus, error) {
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &before); err != nil {
		return MemlockStatus{}, err
	}
	st := MemlockStatus{
		BeforeCur: before.Cur, BeforeMax: before.Max,
		AfterCur: before.Cur, AfterMax: before.Max,
	}
	inf := unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY}
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &inf); err != nil {
		return st, err
	}
	var after unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &after); err != nil {
		return st, err
	}
	st.AfterCur, st.AfterMax = after.Cur, after.Max
	st.Raised = after.Cur == unix.RLIM_INFINITY
	return st, nil
}
