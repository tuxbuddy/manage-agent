package httpreport

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/sensorline"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// 常驻插件 stdout 事件流 → 类型化遥测管道（manage-agent#81）。
//
// 插件管理器在 telemetry.bpf_stream.enabled=true 时为常驻插件接管 stdout，
// 逐行经 internal/sensorline 分类后调用本 sink：
//
//   - schema == "bpf-event/v1" → 批量化后封装为 PluginData(data_type=42)；
//   - record == "histogram"    → 与配对事件（同 artifact_ref）合并成
//     manage-service typed.go 约定的直方图批次形态，封装为
//     PluginData(data_type=41)；
//   - record 其他值（probe.status / *.stats 等本地记录）→ 只写结构化
//     日志与 manage_agent_bpf_stream_local_records_total 指标，不进
//     控制面事件表（D3-A：避免非契约数据污染 kind 表）；
//   - 非法/非契约行 → 丢弃并告警（契约事件经共享 bpfevent 校验器把关）。
//
// 批次经既有 events 级管道上报（PluginReporter.Report 按 DataType 分流：
// 41/42 归 events 级 → 内存队列 + 磁盘 spool 补发，原始 observed_at 原样
// 保留，断链不丢）。
const (
	// bpfStreamDefaultWindow 是批量化时间窗口（5s）。
	bpfStreamDefaultWindow = 5 * time.Second
	// bpfStreamDefaultMaxLines 是单批条数上限（200 行）。
	bpfStreamDefaultMaxLines = 200
	// bpfStreamDefaultMaxBytes 是单批未压缩 JSON 字节上限（1MiB）；
	// 同时受限于 classifyTelemetry 的 4MiB 解压上限与内存卫生。
	bpfStreamDefaultMaxBytes = 1 << 20
	// bpfStreamMaxPendingRefs 是事件元数据配对表上限（按 artifact_ref 绑定
	// 直方图产物；有界防异常输出导致内存增长）。
	bpfStreamMaxPendingRefs = 256
)

// BPFStreamOptions 是事件流批量化参数；零值取生产缺省（5s / 200 行 /
// 1MiB）。测试可注入短窗口/小批次。
type BPFStreamOptions struct {
	BatchWindow   time.Duration
	BatchMaxLines int
	BatchMaxBytes int
}

// pluginDataSink 是 sink 需要的上报能力：*PluginReporter 与旧 TCP 模式的
// *data.Reporter 都满足。
type pluginDataSink interface {
	Report(data []byte, taskID uint64) error
}

type pluginStreamState struct {
	version         string
	events          []map[string]any
	eventsBytes     int
	histograms      []map[string]any
	histogramsBytes int
	// refs 保存带 artifact_ref 的契约事件（直方图摘要事件）；随后的
	// record=histogram 产物据此补齐 unit/labels/source/resource_id。
	refs     map[string]map[string]any
	refOrder []string
}

type streamBatch struct {
	pluginName string
	version    string
	dataType   agent.DataType
	items      []map[string]any
}

// BPFStreamSink 实现 plugin.BPFStreamSink：把常驻插件 stdout 分类结果批量
// 封装为 data_type 41/42 的 zlib(PluginData) 并交给遥测管道。
type BPFStreamSink struct {
	reporter pluginDataSink
	log      logx.Logger

	window   time.Duration
	maxLines int
	maxBytes int

	ctx    context.Context
	cancel context.CancelFunc
	close  sync.Once
	wg     sync.WaitGroup

	mu     sync.Mutex
	states map[string]*pluginStreamState
}

// NewBPFStreamSink 构造事件流 sink 并启动批量化定时器（仅在开关开启时
// 构造，关闭时无任何 goroutine/内存开销）。ctx 取消时刷出残余批次并退出。
func NewBPFStreamSink(ctx context.Context, reporter pluginDataSink, log logx.Logger,
	opts BPFStreamOptions,
) *BPFStreamSink {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logx.Nop()
	}
	if opts.BatchWindow <= 0 {
		opts.BatchWindow = bpfStreamDefaultWindow
	}
	if opts.BatchMaxLines <= 0 {
		opts.BatchMaxLines = bpfStreamDefaultMaxLines
	}
	if opts.BatchMaxBytes <= 0 {
		opts.BatchMaxBytes = bpfStreamDefaultMaxBytes
	}
	child, cancel := context.WithCancel(ctx)
	s := &BPFStreamSink{
		reporter: reporter,
		log:      log,
		window:   opts.BatchWindow,
		maxLines: opts.BatchMaxLines,
		maxBytes: opts.BatchMaxBytes,
		ctx:      child,
		cancel:   cancel,
		states:   make(map[string]*pluginStreamState),
	}
	s.wg.Add(1)
	go s.flushLoop()
	return s
}

// Close 停止批量化定时器并刷出残余批次（幂等）。
func (s *BPFStreamSink) Close() {
	if s == nil {
		return
	}
	s.close.Do(func() { s.cancel() })
	s.wg.Wait()
}

func (s *BPFStreamSink) flushLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.window)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			s.flushAll()
			return
		case <-ticker.C:
			s.flushAll()
		}
	}
}

// HandleBPFStreamRecord 实现 plugin.BPFStreamSink：分类处理一行 sensor
// stdout。快速返回（不在本函数做网络/磁盘 I/O；Report 仅入内存队列或
// spool）。
func (s *BPFStreamSink) HandleBPFStreamRecord(pluginName, pluginVersion string, rec sensorline.Record) {
	if s == nil || rec.Raw == "" {
		return
	}
	switch rec.Kind {
	case sensorline.KindEvent:
		s.handleEvent(pluginName, pluginVersion, rec)
	case sensorline.KindHistogram:
		s.handleHistogram(pluginName, pluginVersion, rec)
	case sensorline.KindLocal:
		s.handleLocalRecord(pluginName, rec)
	default:
		s.log.Debug("bpf stream non-contract line ignored",
			"plugin", pluginName, "line_bytes", len(rec.Raw))
	}
}

func (s *BPFStreamSink) stateLocked(pluginName string) *pluginStreamState {
	st := s.states[pluginName]
	if st == nil {
		st = &pluginStreamState{refs: make(map[string]map[string]any)}
		s.states[pluginName] = st
	}
	return st
}

func (s *BPFStreamSink) handleEvent(pluginName, pluginVersion string, rec sensorline.Record) {
	obj := rec.Object
	if err := bpfevent.ValidateEventMap(obj); err != nil {
		s.log.Warn("dropping invalid bpf-event/v1 record",
			"plugin", pluginName, "error", err.Error())
		return
	}
	var batch streamBatch
	s.mu.Lock()
	st := s.stateLocked(pluginName)
	st.version = pluginVersion
	st.events = append(st.events, obj)
	st.eventsBytes += len(rec.Raw)
	if ref, _ := obj["artifact_ref"].(string); ref != "" {
		if _, exists := st.refs[ref]; !exists {
			st.refOrder = append(st.refOrder, ref)
		}
		st.refs[ref] = obj
		for len(st.refOrder) > bpfStreamMaxPendingRefs {
			oldest := st.refOrder[0]
			st.refOrder = st.refOrder[1:]
			delete(st.refs, oldest)
		}
	}
	if len(st.events) >= s.maxLines || st.eventsBytes >= s.maxBytes {
		items := st.events
		st.events = nil
		st.eventsBytes = 0
		batch = streamBatch{pluginName: pluginName, version: st.version,
			dataType: dataTypeBPFKernelEvent, items: items}
	}
	s.mu.Unlock()
	if len(batch.items) > 0 {
		s.emitBatch(batch)
	}
}

func (s *BPFStreamSink) handleHistogram(pluginName, pluginVersion string, rec sensorline.Record) {
	obj := rec.Object
	hist, _ := obj["histogram"].(map[string]any)
	if hist == nil {
		if _, ok := obj["buckets"]; ok {
			hist = obj
		}
	}
	if hist == nil {
		s.log.Warn("dropping histogram record without histogram object", "plugin", pluginName)
		return
	}
	if err := bpfevent.ValidateHistogramMap(hist); err != nil {
		s.log.Warn("dropping invalid histogram record",
			"plugin", pluginName, "error", err.Error())
		return
	}
	kind, _ := obj["kind"].(string)
	observedAt, _ := obj["observed_at"].(string)
	artifactRef, _ := obj["artifact_ref"].(string)

	// 取配对事件的元数据（同 artifact_ref 的 bpf-event/v1 行）并移除，
	// 避免长期占用配对表；事件行本身仍按 data_type=42 上送。
	var paired map[string]any
	s.mu.Lock()
	st := s.stateLocked(pluginName)
	if artifactRef != "" {
		if event, ok := st.refs[artifactRef]; ok {
			paired = event
			delete(st.refs, artifactRef)
			for i, ref := range st.refOrder {
				if ref == artifactRef {
					st.refOrder = append(st.refOrder[:i], st.refOrder[i+1:]...)
					break
				}
			}
		}
	}
	s.mu.Unlock()

	// 经共享构造器校验 kind/observed_at 并补出单位，同时得到 p99 语义
	// 的批次信封（41 载荷只需要 buckets 与信封字段，不重复发 value）。
	rawHist, err := json.Marshal(hist)
	if err != nil {
		s.log.Warn("marshal histogram record failed", "plugin", pluginName, logx.ErrKey, err)
		return
	}
	event, err := bpfevent.HistogramBatchEvent(rawHist, kind, observedAt, artifactRef)
	if err != nil {
		s.log.Warn("dropping histogram record rejected by bpf-event/v1 contract",
			"plugin", pluginName, "error", err.Error())
		return
	}
	item := map[string]any{
		"schema":      bpfevent.SchemaID,
		"kind":        event["kind"],
		"observed_at": event["observed_at"],
		"unit":        event["unit"],
		"buckets":     hist["buckets"],
	}
	if artifactRef != "" {
		item["artifact_ref"] = artifactRef
	}
	for _, field := range []string{"count", "sum", "min", "max"} {
		if value, ok := hist[field]; ok && value != nil {
			item[field] = value
		}
	}
	// labels/source/resource_id 优先取记录自身，缺失时从配对事件补齐
	// （事件行带 quality/容器标签/window 等维度，直方图产物行不含）。
	for _, field := range []string{"labels", "source", "resource_id"} {
		if value, ok := obj[field]; ok && value != nil {
			item[field] = value
		} else if paired != nil {
			if value, ok := paired[field]; ok && value != nil {
				item[field] = value
			}
		}
	}

	var batch streamBatch
	s.mu.Lock()
	st = s.stateLocked(pluginName)
	st.version = pluginVersion
	st.histograms = append(st.histograms, item)
	st.histogramsBytes += len(rec.Raw)
	if len(st.histograms) >= s.maxLines || st.histogramsBytes >= s.maxBytes {
		items := st.histograms
		st.histograms = nil
		st.histogramsBytes = 0
		batch = streamBatch{pluginName: pluginName, version: st.version,
			dataType: dataTypeBPFHistogram, items: items}
	}
	s.mu.Unlock()
	if len(batch.items) > 0 {
		s.emitBatch(batch)
	}
}

// handleLocalRecord 处理传感器本地记录（D3-A）：结构化日志 + 本地指标，
// 不进控制面事件表。
func (s *BPFStreamSink) handleLocalRecord(pluginName string, rec sensorline.Record) {
	name := sensorline.RecordName(rec.Object)
	if name == "" {
		return
	}
	metrics.ObserveBPFStreamLocal(pluginName)
	s.log.Info("bpf stream local record",
		"plugin", pluginName,
		"record", name,
		"probe", stringField(rec.Object, "probe"),
		"phase", stringField(rec.Object, "phase"),
		"reason", stringField(rec.Object, "reason"))
}

func stringField(obj map[string]any, key string) string {
	value, _ := obj[key].(string)
	return value
}

// FlushBPFStream 实现 plugin.BPFStreamSink：插件进程退出后立即刷出该插件
// 未满窗批次（避免最后窗口等批量化定时器）。
func (s *BPFStreamSink) FlushBPFStream(pluginName string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	st := s.states[pluginName]
	var batches []streamBatch
	if st != nil {
		batches = s.takeBatchesLocked(pluginName, st)
	}
	s.mu.Unlock()
	s.emitBatches(batches)
}

func (s *BPFStreamSink) flushAll() {
	s.mu.Lock()
	var batches []streamBatch
	for name, st := range s.states {
		batches = append(batches, s.takeBatchesLocked(name, st)...)
	}
	s.mu.Unlock()
	s.emitBatches(batches)
}

func (s *BPFStreamSink) takeBatchesLocked(pluginName string, st *pluginStreamState) []streamBatch {
	var batches []streamBatch
	if len(st.events) > 0 {
		batches = append(batches, streamBatch{
			pluginName: pluginName, version: st.version,
			dataType: dataTypeBPFKernelEvent, items: st.events,
		})
		st.events = nil
		st.eventsBytes = 0
	}
	if len(st.histograms) > 0 {
		batches = append(batches, streamBatch{
			pluginName: pluginName, version: st.version,
			dataType: dataTypeBPFHistogram, items: st.histograms,
		})
		st.histograms = nil
		st.histogramsBytes = 0
	}
	return batches
}

func (s *BPFStreamSink) emitBatches(batches []streamBatch) {
	for _, batch := range batches {
		s.emitBatch(batch)
	}
}

func (s *BPFStreamSink) emitBatch(batch streamBatch) {
	if len(batch.items) == 0 || s.reporter == nil {
		return
	}
	body, err := json.Marshal(batch.items)
	if err != nil {
		s.log.Warn("marshal bpf stream batch failed",
			"plugin", batch.pluginName, "data_type", int(batch.dataType), logx.ErrKey, err)
		return
	}
	payload, err := encodeBPFPluginData(batch.pluginName, batch.version, batch.dataType, body)
	if err != nil {
		s.log.Warn("encode bpf stream PluginData failed",
			"plugin", batch.pluginName, "data_type", int(batch.dataType), logx.ErrKey, err)
		return
	}
	// 层级带外传入（#122）：data_type 打包时已知，避免 Report 再把
	// 自己刚压好的批次解压解析一遍。旧 TCP 模式的 sink 不支持时回落
	// Report（其内部分类与这里的映射同口径，只是多一次解压）。
	tiered, ok := s.reporter.(interface {
		ReportAsTier(data []byte, taskID uint64, tier telemetryTier) error
	})
	var reportErr error
	if ok {
		reportErr = tiered.ReportAsTier(payload, 0, telemetryTierForDataType(batch.dataType))
	} else {
		reportErr = s.reporter.Report(payload, 0)
	}
	if reportErr != nil {
		s.log.Warn("report bpf stream batch failed",
			"plugin", batch.pluginName, "data_type", int(batch.dataType), logx.ErrKey, reportErr)
	}
}

// encodeBPFPluginData 把一批 JSON 记录封装为 zlib(PluginData)（与线上
// 插件数据口径一致：Name/Version/DataType/Data）。
func encodeBPFPluginData(name, version string, dataType agent.DataType, body []byte) ([]byte, error) {
	if name == "" {
		name = "unknown"
	}
	pd := &agent.PluginData{
		Name:     name,
		Version:  version,
		DataType: dataType,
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
