// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package heartbeat

import (
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/version"
	commonpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/common"
	hbpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/heartbeat"
	"github.com/yi-nology/manage-agent/internal/connector"
)

// Reporter 周期性地向心跳网关发送心跳。
type Reporter struct {
	conn      *connector.Connector
	interval  time.Duration
	agentID   uint64
	startTime time.Time
	quit      chan struct{}
	stopOnce  sync.Once
	log       *zap.Logger
}

// New 创建一个新的心跳上报器。
func New(conn *connector.Connector, intervalSec int, agentID uint64, log *zap.Logger) *Reporter {
	return &Reporter{
		conn:      conn,
		interval:  time.Duration(intervalSec) * time.Second,
		agentID:   agentID,
		startTime: time.Now(),
		quit:      make(chan struct{}),
		log:       log,
	}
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
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	// 启动后立刻发送一次心跳。
	r.send()

	for {
		select {
		case <-ticker.C:
			r.send()
		case <-r.quit:
			return
		}
	}
}

func (r *Reporter) send() {
	req := &hbpb.HeartbeatRequest{
		Identity: &commonpb.AgentIdentity{
			AgentId: r.agentID,
		},
		AgentVersion:  version.Version,
		UptimeSeconds: int64(time.Since(r.startTime).Seconds()),
	}

	payload, err := proto.Marshal(req)
	if err != nil {
		r.log.Error("marshal heartbeat failed", zap.Error(err))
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
			r.log.Warn("heartbeat send failed", zap.Int("attempt", attempt+1), zap.Error(err))
			if attempt < 2 {
				time.Sleep(3 * time.Second)
			}
			continue
		}
		r.log.Debug("heartbeat sent", zap.Uint64("agent_id", r.agentID))
		return
	}
	r.log.Error("heartbeat send failed after 3 attempts, triggering reconnect")
	r.conn.TriggerReconnect("heartbeat_3_failures")
}
