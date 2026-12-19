package plugin

import (
	"fmt"
	"testing"
	"time"

	"github.com/oekit/logx"
)

// fakeExitedPlugin 构造一个「已退出」的运行表条目：Pid<=0 使 alive()=false，
// CleanupRunningPlugins 会将其从运行表删除（持锁写侧），而无需真实子进程。
func fakeExitedPlugin(name string) *RunningPlugin {
	return &RunningPlugin{
		Plugin: &Plugin{Name: name},
		Pid:    -1,
		doneCh: make(chan error),
		log:    logx.Nop(),
	}
}

// TestManager_Stop_ConcurrentWithCleanupMonitoring 复现 #116：
// Stop() 遍历 RunningPlugins 期间，监控循环（这里压成紧循环）持锁
// delete 已退出条目。修复前 Stop 不持锁读 map，-race 下报
// DATA RACE（不开 race 则是 concurrent map iteration and map write fatal）。
// 修复后 Stop 在锁下取快照再放锁遍历，本测试在 -race 下稳定通过。
func TestManager_Stop_ConcurrentWithCleanupMonitoring(t *testing.T) {
	mgr := &Manager{
		Plugins:        map[string]*Plugin{},
		AllPlugins:     map[string]*Plugin{},
		RunningPlugins: make(map[string]*RunningPlugin),
		log:            newTestLogger(),
	}

	// 足够多的条目拉长遍历窗口，让修复前的交错在 -race 下必然命中。
	populate := func() {
		mgr.Lock.Lock()
		for i := 0; i < 500; i++ {
			name := fmt.Sprintf("race-p-%d", i)
			mgr.RunningPlugins[name] = fakeExitedPlugin(name)
		}
		mgr.Lock.Unlock()
	}
	populate()

	stopMonitor := make(chan struct{})
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		for {
			select {
			case <-stopMonitor:
				return
			default:
			}
			// 模拟 1s 一次的插件监控循环（CleanupRunningPlugins 持锁删除），
			// 这里压成紧循环以稳定复现交错；随后重新填充运行表，
			// 模拟插件再次拉起进入运行表，保证写侧持续发生。
			mgr.CleanupRunningPlugins()
			populate()
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.Stop()
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop() 10s 内未返回")
	}
	close(stopMonitor)
	<-monitorDone

	// 监控退出前最后一次 populate 可能刚写入新条目；再跑一轮清理，
	// 之后停机后的运行表应为空。
	mgr.CleanupRunningPlugins()
	mgr.Lock.Lock()
	remaining := len(mgr.RunningPlugins)
	mgr.Lock.Unlock()
	if remaining != 0 {
		t.Fatalf("停机后运行表应被清空，实际剩余 %d 项", remaining)
	}
}
