package heartbeat

import (
	"sync"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/protocol"
	"github.com/tuxbuddy/manage-agent/internal/version"
	commonpb "github.com/tuxbuddy/manage-agent/plugins/protocol/common"
	hbpb "github.com/tuxbuddy/manage-agent/plugins/protocol/heartbeat"
)

// FrameSender 是心跳上报需要的最小连接能力。
//
// 生产环境由 *connector.Connector 满足；抽成接口是为了让心跳的载荷内容
// （生效配置版本）与间隔热生效可以被单测直接验证。
type FrameSender interface {
	SendFrame(frame *protocol.Frame) error
	TriggerReconnect(reason string)
}

// Reporter 周期性地向心跳网关发送心跳。
//
// 心跳间隔与「生效配置版本」都可以在运行期变更（manage-agent#27）：
//   - 间隔由外部 provider 提供（config.Runtime），配置热生效后下一次心跳
//     就按新间隔排期，不需要重连；
//   - 版本号随心跳上报，控制面拿它与期望版本对账，发现「已下发但未生效」。
type Reporter struct {
	conn      FrameSender
	interval  time.Duration
	agentID   uint64
	startTime time.Time
	quit      chan struct{}
	stopOnce  sync.Once
	log       logx.Logger

	// mu 保护下面两个来源函数：写入方（配置下发）与读取方（心跳循环）并发。
	mu         sync.RWMutex
	intervalFn func() time.Duration
	versionFn  func() string
}

// New 创建一个新的心跳上报器。
func New(conn FrameSender, intervalSec int, agentID uint64, log logx.Logger) *Reporter {
	return &Reporter{
		conn:      conn,
		interval:  time.Duration(intervalSec) * time.Second,
		agentID:   agentID,
		startTime: time.Now(),
		quit:      make(chan struct{}),
		log:       log,
	}
}

// SetIntervalProvider 设置心跳间隔的来源（热生效用，manage-agent#27）。
//
// provider 返回当前生效的间隔；每发完一次心跳就按新间隔重排下一次，
// 因此配置下发后不需要重连即可生效。传 nil 表示沿用构造时的间隔。
func (r *Reporter) SetIntervalProvider(fn func() time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.intervalFn = fn
}

// SetConfigVersionProvider 设置「当前生效配置版本」的来源（manage-agent#27）。
//
// 控制面拿它与期望版本对账，发现「已下发但未生效」的漂移。传 nil 则不上报。
func (r *Reporter) SetConfigVersionProvider(fn func() string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.versionFn = fn
}

// Start 启动心跳发送循环。
func (r *Reporter) Start() {
	go r.run()
}

// Stop 停止心跳上报器。可安全地被多次调用。
func (r *Reporter) Stop() {
	r.stopOnce.Do(func() {
		close(r.quit)
	})
}

func (r *Reporter) run() {
	// 启动后立刻发送一次心跳。
	r.send()

	for {
		// 用 timer 而不是 ticker：间隔可能被热生效改掉，下一轮按新间隔排期。
		timer := time.NewTimer(r.currentInterval())
		select {
		case <-timer.C:
			r.send()
		case <-r.quit:
			timer.Stop()
			return
		}
	}
}

// currentInterval 返回本轮心跳要等待的间隔。
func (r *Reporter) currentInterval() time.Duration {
	r.mu.RLock()
	fn := r.intervalFn
	r.mu.RUnlock()
	if fn != nil {
		if d := fn(); d > 0 {
			return d
		}
	}
	return r.interval
}

// configVersion 返回当前生效配置的版本号（未上报时为空）。
func (r *Reporter) configVersion() string {
	r.mu.RLock()
	fn := r.versionFn
	r.mu.RUnlock()
	if fn == nil {
		return ""
	}
	return fn()
}

func (r *Reporter) send() {
	req := &hbpb.HeartbeatRequest{
		Identity: &commonpb.AgentIdentity{
			AgentId: r.agentID,
		},
		AgentVersion:  version.Version,
		UptimeSeconds: int64(time.Since(r.startTime).Seconds()),
	}
	if v := r.configVersion(); v != "" {
		req.ConfigVersion = v
	}
	// 携带本地持久化观测块（persistence_stats，#42）与可选扩展块（#43 的
	// edge 离线窗口）。SystemInfo 是不透明字节字段，网关侧不做解析，
	// JSON 载荷向前兼容；无内容时保持 nil，不改变既有帧形态。
	if blob := SystemInfoJSON(); len(blob) > 0 {
		req.SystemInfo = blob
	}

	payload, err := proto.Marshal(req)
	if err != nil {
		r.log.Error("marshal heartbeat failed", logx.ErrKey, err)
		return
	}

	frame := &protocol.Frame{
		Type:    protocol.TypeHeartbeat,
		Version: protocol.ProtocolVersion,
		SeqID:   0,
		Payload: payload,
	}

	// 失败时以 3 秒为间隔最多再重试 2 次（共 3 次发送尝试）。
	for attempt := 0; attempt < 3; attempt++ {
		if err := r.conn.SendFrame(frame); err != nil {
			r.log.Warn("heartbeat send failed", "attempt", attempt+1, logx.ErrKey, err)
			if attempt < 2 {
				time.Sleep(3 * time.Second)
			}
			continue
		}
		r.log.Debug("heartbeat sent", "agent_id", r.agentID)
		return
	}
	r.log.Error("heartbeat send failed after 3 attempts, triggering reconnect")
	r.conn.TriggerReconnect("heartbeat_3_failures")
}
