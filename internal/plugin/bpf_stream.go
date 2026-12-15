package plugin

import (
	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/sensorline"
)

// 常驻插件 stdout 事件流接入（manage-agent#81，D1-A）：
//
// 当 telemetry.bpf_stream.enabled=true 时，插件管理器为启用的常驻插件
// （mode: daemon，或历史 timeout<0 的 cron 常驻进程）接管 stdout：
//   - 逐行读取，单行超过 maxStreamLineBytes 整行丢弃并告警（有界缓冲，
//     防止无换行的异常输出打爆 agent 内存）；
//   - 复用 internal/sensorline 分类器（与诊断任务路径同一套解析）：
//     bpf-event/v1 契约事件 / record=histogram 产物 / 本地记录；
//   - 分类结果交给注入的 BPFStreamSink（由 httpreport 遥测管道实现，
//     封装 data_type 41/42 走 events 级队列 + 磁盘 spool）。
//
// 开关关闭时 RunPlugin 完全不碰 cmd.Stdout（不创建管道、不启动读
// goroutine），插件行为与历史逐字节一致。

// maxStreamLineBytes 是常驻事件流单行上限（1 MiB）。
const maxStreamLineBytes = sensorline.DefaultMaxLineBytes

// pendingStreamRecordCap 是遥测 sink 尚未接线时的早期记录缓冲上限。
// 正常情况下插件先于 httpreport 启动，注册完成/遥测管道接线前的少量
// 输出先暂存，接线后按序交付；超限丢弃并节流告警（绝不无界堆积）。
const pendingStreamRecordCap = 1024

// BPFStreamSink 消费常驻插件 stdout 的分类结果。
// 实现方不得阻塞：HandleBPFStreamRecord 在子进程 stdout 拷贝 goroutine
// 上同步调用，必须快速入队/落盘。
type BPFStreamSink interface {
	// HandleBPFStreamRecord 处理一行分类结果（含空/非 JSON 行，由实现方
	// 决定记录或忽略）。
	HandleBPFStreamRecord(pluginName, pluginVersion string, rec sensorline.Record)
	// FlushBPFStream 在插件进程退出后立即刷出该插件尚未满窗的批次。
	FlushBPFStream(pluginName string)
}

type pendingStreamRecord struct {
	pluginName    string
	pluginVersion string
	rec           sensorline.Record
}

// isResidentPlugin 判定插件是否常驻：显式 daemon 模式，或历史 cron 调度
// 的常驻进程（timeout < 0，到点已在跑则跳过）。只有常驻插件才有持续的
// stdout JSON Lines 事件流。
func isResidentPlugin(plugin *Plugin) bool {
	return plugin.IsDaemon() || plugin.Timeout < 0
}

// bpfStreamWriter 是挂在 cmd.Stdout 上的有界行读取器（os/exec 在子进程
// 存在非 *os.File Stdout 时启动拷贝 goroutine，cmd.Wait 会等它排空）。
type bpfStreamWriter struct {
	pluginName    string
	pluginVersion string
	log           logx.Logger
	buf           *sensorline.LineBuffer
	emit          func(pluginName, pluginVersion string, rec sensorline.Record)
}

func newBPFStreamWriter(pluginName, pluginVersion string, log logx.Logger,
	emit func(pluginName, pluginVersion string, rec sensorline.Record),
) *bpfStreamWriter {
	return &bpfStreamWriter{
		pluginName:    pluginName,
		pluginVersion: pluginVersion,
		log:           log,
		buf:           sensorline.NewLineBuffer(maxStreamLineBytes),
		emit:          emit,
	}
}

// Write 实现 io.Writer：切行 → 共享分类器 → 交付 sink。
func (w *bpfStreamWriter) Write(p []byte) (int, error) {
	before := w.buf.Truncated()
	w.buf.Feed(p, func(line string) {
		rec := sensorline.Classify(line)
		if rec.Raw == "" {
			return
		}
		w.emit(w.pluginName, w.pluginVersion, rec)
	})
	if truncated := w.buf.Truncated() - before; truncated > 0 {
		if w.log != nil {
			w.log.Warn("bpf stream line exceeded max length; dropped",
				"plugin", w.pluginName,
				"max_line_bytes", maxStreamLineBytes,
				"dropped_lines", truncated,
				"dropped_total", w.buf.Truncated())
		}
	}
	return len(p), nil
}

// SetBPFStreamSink 注入常驻插件事件流消费端（httpreport 遥测管道）。
// 开关关闭时忽略；接线前暂存的早期记录按序补投。
func (m *Manager) SetBPFStreamSink(sink BPFStreamSink) {
	if m == nil || !m.streamEnabled || sink == nil {
		return
	}
	m.streamMu.Lock()
	m.streamSink = sink
	pending := m.streamPending
	m.streamPending = nil
	m.streamMu.Unlock()
	for _, item := range pending {
		sink.HandleBPFStreamRecord(item.pluginName, item.pluginVersion, item.rec)
	}
}

// handleStreamRecord 把 writer 产出的一行交付 sink；sink 尚未接线时进入
// 有界待投缓冲（超限丢弃并节流告警）。
func (m *Manager) handleStreamRecord(pluginName, pluginVersion string, rec sensorline.Record) {
	if m == nil || !m.streamEnabled {
		return
	}
	m.streamMu.Lock()
	sink := m.streamSink
	if sink == nil {
		if len(m.streamPending) < pendingStreamRecordCap {
			m.streamPending = append(m.streamPending, pendingStreamRecord{
				pluginName: pluginName, pluginVersion: pluginVersion, rec: rec,
			})
			m.streamMu.Unlock()
			return
		}
		m.streamPendingDropped++
		dropped := m.streamPendingDropped
		warn := !m.streamDropWarned
		m.streamDropWarned = true
		m.streamMu.Unlock()
		if warn && m.log != nil {
			m.log.Warn("bpf stream sink not attached; dropping plugin stdout records",
				"plugin", pluginName, "pending_cap", pendingStreamRecordCap,
				"dropped_total", dropped)
		}
		return
	}
	m.streamMu.Unlock()
	sink.HandleBPFStreamRecord(pluginName, pluginVersion, rec)
}

// flushStream 在插件实例退出后立即刷出该插件未满窗批次。
func (m *Manager) flushStream(pluginName string) {
	if m == nil || !m.streamEnabled {
		return
	}
	m.streamMu.Lock()
	sink := m.streamSink
	m.streamMu.Unlock()
	if sink != nil {
		sink.FlushBPFStream(pluginName)
	}
}
