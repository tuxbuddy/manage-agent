package httpreport

import (
	"context"
	"time"

	"go.uber.org/zap"
)

// PluginReporter 把 Unix socket 收到的插件原始数据转发到 manage-service。
// 与 TCP 模式的 data.Reporter 接口保持一致，便于 datachan.Server 复用。
type PluginReporter struct {
	client  *Client
	agentID func() uint64
	log     *zap.Logger
}

// NewPluginReporter 构造插件数据上报器。
func NewPluginReporter(client *Client, agentID func() uint64, log *zap.Logger) *PluginReporter {
	return &PluginReporter{client: client, agentID: agentID, log: log}
}

// Report 实现 datachan/server.Reporter；失败时做 3 次短退避重试。
func (r *PluginReporter) Report(data []byte, taskID uint64) error {
	id := r.agentID()
	if id == 0 {
		return nil
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err = r.client.UploadPluginData(ctx, id, data)
		cancel()
		if err == nil {
			return nil
		}
		if r.log != nil {
			r.log.Warn("upload plugin data failed",
				zap.Uint64("agent_id", id), zap.Uint64("task_id", taskID),
				zap.Int("attempt", attempt+1), zap.Error(err))
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
	return err
}
