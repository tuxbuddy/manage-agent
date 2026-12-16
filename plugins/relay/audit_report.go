// OPEN 审计事件批量上报（manage-service#82）。
//
// 默认关：relay.audit.enabled=false 时不建 reporter/goroutine，节点也不产生
// 审计事件。开启后入口节点把 OPEN 审计事件写入有界内存队列，按 1s 周期
// 打包为 PluginData(data_type=43, zlib 压缩) 经插件 SDK 推给本机 agent，
// agent 走 events 级遥测通道（队列 + 磁盘 spool）上报控制面。
package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	relayAuditDataType   = agent.DataType(43)
	relayAuditQueueDepth = 1024
	relayAuditBatchSize  = 100
	relayAuditFlushEvery = time.Second
)

type relayAuditPushFunc func(pluginName string, data []byte) error

type auditReporter struct {
	ch      chan relay.OpenAuditEvent
	push    relayAuditPushFunc
	log     *slog.Logger
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	dropped atomic.Int64
	pushed  atomic.Int64
}

func newAuditReporter(parent context.Context, cfg config.Config, log *slog.Logger) *auditReporter {
	if !cfg.Audit.Enabled {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(parent)
	r := &auditReporter{
		ch:     make(chan relay.OpenAuditEvent, relayAuditQueueDepth),
		push:   sdk.Push,
		log:    log,
		cancel: cancel,
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.run(ctx)
	}()
	return r
}

// Sink 实现 relay.Options.AuditSink：队列满时丢弃并计数，不阻塞数据面。
func (r *auditReporter) Sink(ev relay.OpenAuditEvent) {
	if r == nil {
		return
	}
	select {
	case r.ch <- ev:
	default:
		r.dropped.Add(1)
	}
}

func (r *auditReporter) Dropped() int64 { return r.dropped.Load() }

// Close 停止接收并冲刷队列中剩余事件。
func (r *auditReporter) Close() {
	if r == nil {
		return
	}
	r.cancel()
	r.wg.Wait()
}

func (r *auditReporter) run(ctx context.Context) {
	ticker := time.NewTicker(relayAuditFlushEvery)
	defer ticker.Stop()
	batch := make([]relay.OpenAuditEvent, 0, relayAuditBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		frame, err := encodeRelayAuditBatch(batch)
		if err == nil {
			err = r.push(PluginName, frame)
		}
		if err != nil {
			r.log.Warn("relay audit push failed", "events", len(batch), "err", err)
		} else {
			r.pushed.Add(int64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case ev := <-r.ch:
					batch = append(batch, ev)
					if len(batch) >= relayAuditBatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		case ev := <-r.ch:
			batch = append(batch, ev)
			if len(batch) >= relayAuditBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// encodeRelayAuditBatch 把一批审计事件编码为 zlib(PluginData{DataType:43})。
func encodeRelayAuditBatch(events []relay.OpenAuditEvent) ([]byte, error) {
	body, err := json.Marshal(events)
	if err != nil {
		return nil, err
	}
	pd := &agent.PluginData{
		Name:     PluginName,
		Version:  PluginVersion,
		DataType: relayAuditDataType,
		Data:     [][]byte{body},
	}
	raw, err := proto.Marshal(pd)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
