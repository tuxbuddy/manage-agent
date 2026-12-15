package bridge

import (
	"sync"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/logger"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// ItemBuffer 是 Runtime 与推送循环之间的有界缓冲（kernel-monitor 同纪律）：
// agent 长时间不可达时丢最旧，防止内存无界增长；TakeAll 原子取空。
type ItemBuffer struct {
	mu    sync.Mutex
	items []*agent.MetricsData
	max   int
}

// NewItemBuffer 构造缓冲（max <=0 视为不设限）。
func NewItemBuffer(max int) *ItemBuffer {
	return &ItemBuffer{max: max}
}

// Add 追加一批条目；超上限丢最旧并打日志（不静默）。
func (b *ItemBuffer) Add(items []*agent.MetricsData) {
	if len(items) == 0 {
		return
	}
	b.mu.Lock()
	b.items = append(b.items, items...)
	if b.max > 0 && len(b.items) > b.max {
		dropped := len(b.items) - b.max
		b.items = b.items[dropped:]
		b.mu.Unlock()
		logger.Warn("Metric buffer overflow, dropped %d oldest items", dropped)
		return
	}
	b.mu.Unlock()
}

// TakeAll 原子取走全部条目。
func (b *ItemBuffer) TakeAll() []*agent.MetricsData {
	b.mu.Lock()
	defer b.mu.Unlock()
	items := b.items
	b.items = nil
	return items
}

// Len 当前缓冲条目数（测试断言用）。
func (b *ItemBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}
