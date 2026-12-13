package data

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/connector"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/protocol"
	commonpb "github.com/tuxbuddy/manage-agent/plugins/protocol/common"
	datapb "github.com/tuxbuddy/manage-agent/plugins/protocol/data"
)

// LargeReporter 驱动 agent 端的拉取协议：
// DATA_REQ_NEW → （循环：DATA_UPLOAD_FRAG ⇄ DATA_REQUIRE_FRAG） → DATA_FINISH。
//
// 生命周期：
//  1. 通过 NewLargeReporter 构造（接入 connector + ongoing store）。
//  2. 通过 RegisterHandlers(dispatcher) 注册入站帧处理器。
//  3. 启动时调用一次 Resume(ctx)，重试上一次进程实例残留的所有行。
//  4. 对每个载荷同步调用 Report(data, dataID, sourcePath)。
//
// 线程安全：Report 可被多个 goroutine 并发调用；每次调用按服务端分配
// 的 task_id 管理自己的 pending 通道。session map 由互斥锁保护。
type LargeReporter struct {
	conn    ConnectorSender
	store   *OngoingStore
	agentID uint64
	cfg     LargeReporterConfig
	log     logx.Logger

	mu         sync.Mutex
	pending    map[uint64]chan *protocol.Frame // task_id -> 收件箱
	metrics    largeMetrics
	sessions   map[uint64]*sessionContext // task_id -> 会话上下文（REQ_NEW 阶段尚无 task_id 时按占位符索引）
	nextByTask map[uint64]sessionNext     // task_id -> 下一步指令的握手槽（由 sendFragmentWithRetry 填入，runSession 消费）
	// newSessionSeq 在全新会话（oldTaskID==0）等待 DATA_REQ_NEW_RESP 期间，
	// 把请求帧的 SeqID 映射到对应的占位符 waitKey，使响应能按 SeqID 精确路由，
	// 而非依赖遍历 0xFF 前缀占位符（map 遍历顺序不确定，并发会话会串扰）。
	newSessionSeq map[uint32]uint64 // SeqID -> 占位符 waitKey（仅全新会话握手阶段）
}

// sessionContext 捕获上报 goroutine 响应服务器命令所需的数据。
// 它在进入 Report 时创建，在退出时销毁。
type sessionContext struct {
	dataID   uint64
	data     []byte
	totalMD5 string
	source   string
}

// LargeReporterConfig 集中管理那些否则会散落在实现里的"魔法数字"配置项。
//
// 所有字段都有合理默认值，由 defaultLargeReporterConfig() 填充。
type LargeReporterConfig struct {
	MaxDataSize         uint64        // 规范 agent-large-data-pull-client §"超尺寸载荷硬拒绝"
	PerFragmentTimeout  time.Duration // 规范 §"每分片超时与重试"
	PerFragmentRetries  int           // 默认 3（总尝试次数 = 1+retries）
	SessionTimeout      time.Duration // 单次 Report 调用的整体上限（文档 §D.4）
	ReqNewWaitTimeout   time.Duration // 等待 DATA_REQ_NEW_RESP 的时长
	RestartRetries      int           // 规范 §"RESTART 清状态后重试一次" => 默认 1
	ResumeSkipOnMissing bool          // 为 true 时，源路径缺失会删除该行并继续（规范 §"源文件缺失"）
}

// DefaultLargeReporterConfig 返回变更说明文档中记录的生产环境默认值。
func DefaultLargeReporterConfig() LargeReporterConfig {
	return LargeReporterConfig{
		MaxDataSize:         20 * 1024 * 1024, // 20 MB
		PerFragmentTimeout:  10 * time.Second,
		PerFragmentRetries:  3,
		SessionTimeout:      10 * time.Minute,
		ReqNewWaitTimeout:   10 * time.Second,
		RestartRetries:      1,
		ResumeSkipOnMissing: true,
	}
}

// ConnectorSender 是 reporter 所需的最小写端接口。
// 把它抽出来便于测试用内存 fake 注入而无需完整 TCP 栈。
// 生产实现是 *connector.Connector。
type ConnectorSender interface {
	SendFrame(frame *protocol.Frame) error
	TriggerReconnect(reason string)
}

// largeMetrics 收集可观测计数器。指标循环在 Start() 后通过周期性
// 日志行暴露。
type largeMetrics struct {
	sessionsStarted  uint64
	sessionsFinished uint64
	sessionsFailed   uint64
	oversizeDropped  uint64
	framesResent     uint64
	restartsReceived uint64
}

// LargeDataStats 返回累计计数快照（本地指标面拉取式采集）。
// 计数随连接代际（epoch）重置，Prometheus 侧按 counter reset 语义处理。
func (r *LargeReporter) LargeDataStats() metrics.LargeDataSnapshot {
	return metrics.LargeDataSnapshot{
		SessionsStarted:  atomic.LoadUint64(&r.metrics.sessionsStarted),
		SessionsFinished: atomic.LoadUint64(&r.metrics.sessionsFinished),
		SessionsFailed:   atomic.LoadUint64(&r.metrics.sessionsFailed),
		OversizeDropped:  atomic.LoadUint64(&r.metrics.oversizeDropped),
		FramesResent:     atomic.LoadUint64(&r.metrics.framesResent),
		RestartsReceived: atomic.LoadUint64(&r.metrics.restartsReceived),
	}
}

// NewLargeReporter 构造一个绑定到指定 agent_id 的 reporter。
// 在任何 Report 调用成功之前，必须已经把它的处理器注册到 Dispatcher
// 上——未注册处理器意味着没有响应路由，每次 Report 调用都会因等待
// DATA_REQ_NEW_RESP 而超时。
func NewLargeReporter(conn ConnectorSender, store *OngoingStore, agentID uint64, cfg LargeReporterConfig, log logx.Logger) *LargeReporter {
	if cfg.PerFragmentTimeout == 0 {
		cfg.PerFragmentTimeout = DefaultLargeReporterConfig().PerFragmentTimeout
	}
	if cfg.PerFragmentRetries == 0 {
		cfg.PerFragmentRetries = DefaultLargeReporterConfig().PerFragmentRetries
	}
	if cfg.SessionTimeout == 0 {
		cfg.SessionTimeout = DefaultLargeReporterConfig().SessionTimeout
	}
	if cfg.ReqNewWaitTimeout == 0 {
		cfg.ReqNewWaitTimeout = DefaultLargeReporterConfig().ReqNewWaitTimeout
	}
	if cfg.MaxDataSize == 0 {
		cfg.MaxDataSize = DefaultLargeReporterConfig().MaxDataSize
	}
	if cfg.RestartRetries == 0 {
		cfg.RestartRetries = DefaultLargeReporterConfig().RestartRetries
	}
	return &LargeReporter{
		conn:          conn,
		store:         store,
		agentID:       agentID,
		cfg:           cfg,
		log:           log,
		pending:       make(map[uint64]chan *protocol.Frame),
		sessions:      make(map[uint64]*sessionContext),
		newSessionSeq: make(map[uint32]uint64),
	}
}

// RegisterHandlers 把 reporter 接入连接器的入站帧调度器，覆盖五个下行
// 帧类型加上 DATA_ERROR（双向）。在启动时调用一次，时机为构造完
// dispatcher 之后、ReadLoop 开始消费帧之前。
func (r *LargeReporter) RegisterHandlers(d *connector.Dispatcher) {
	d.Register(protocol.TypeDataReqNewResp, r.onReqNewResp)
	d.Register(protocol.TypeDataRequireFrag, r.onRequireFrag)
	d.Register(protocol.TypeDataUploadFragResp, r.onUploadFragResp)
	d.Register(protocol.TypeDataFinish, r.onFinish)
	d.Register(protocol.TypeDataRestart, r.onRestart)
	d.Register(protocol.TypeDataError, r.onError)
}

// Report 通过拉取协议将数据发送到后端。它会阻塞直到会话以 FINISH
// 完成、在重试预算之外被 RESTART 失败、或 SessionTimeout 到期。
//
// 方向不变量：这里构造的所有帧都是上行（0x10 / 0x13 / 0x17），因此
// 内部 sendFrame 辅助函数中的下行防御性检查在正常运行下永不触发。
func (r *LargeReporter) Report(data []byte, dataID uint64, sourcePath string) error {
	if uint64(len(data)) > r.cfg.MaxDataSize {
		r.log.Error("large-data report rejected (oversize)",
			"size", len(data), "max", r.cfg.MaxDataSize,
			"data_id", dataID)
		atomic.AddUint64(&r.metrics.oversizeDropped, 1)
		return fmt.Errorf("oversize: %d > %d", len(data), r.cfg.MaxDataSize)
	}

	totalSize := uint64(len(data))
	md5Hex := hashMD5(data)

	// 检查该 dataID 是否有进行中的会话；若有则使用其旧 task_id 续传，
	// 而不是申请一个全新的。
	var oldTaskID uint64
	if r.store != nil {
		if existing, ok, err := r.store.GetByDataID(dataID); err != nil {
			r.log.Warn("ongoing store lookup failed",
				"data_id", dataID, logx.ErrKey, err)
		} else if ok && existing.MD5 == md5Hex && existing.TotalSize == totalSize {
			oldTaskID = existing.TaskID
			r.log.Info("found existing ongoing task, will resume",
				"data_id", dataID, "task_id", oldTaskID)
		}
	}

	// 主尝试 + RESTART 时可选的 1 次重试。
	var lastErr error
	for attempt := 0; attempt <= r.cfg.RestartRetries; attempt++ {
		err := r.runSession(data, dataID, totalSize, md5Hex, sourcePath, oldTaskID, uint32(attempt))
		if err == nil {
			atomic.AddUint64(&r.metrics.sessionsFinished, 1)
			return nil
		}
		lastErr = err
		if !errors.Is(err, errRestart) {
			break
		}
		atomic.AddUint64(&r.metrics.restartsReceived, 1)
		// 收到 RESTART 时，服务端的状态已被清除；无论之前持有什么，
		// 都改用全新的 task_id=0 重试。
		oldTaskID = 0
	}
	atomic.AddUint64(&r.metrics.sessionsFailed, 1)
	return lastErr
}

// errRestart 在服务端以 SESSION_STATUS_RESTART 应答时由 runSession 返回。
// 调用方根据 RestartRetries 预算决定是否重试。
var errRestart = errors.New("session restart requested by server")

// runSession 执行一次完整的 DATA_REQ_NEW → 分片 → FINISH 周期。
func (r *LargeReporter) runSession(data []byte, dataID, totalSize uint64, md5Hex, sourcePath string, oldTaskID uint64, reqTimes uint32) error {
	atomic.AddUint64(&r.metrics.sessionsStarted, 1)

	// 当 oldTaskID 存在时，pending 收件箱用它作为 key 注册；占位符
	// 0 比较特殊，因为多个并发的全新会话会冲突——我们用以 dataID
	// 作为 key 的合成 0xFF 前缀 uint64 槽位，使每个并发 Report 拥有
	// 自己的通道。
	waitKey := oldTaskID
	if waitKey == 0 {
		// 使用 0xFF 前缀的合成 id，几乎不可能与真实服务端 task_id
		// 冲突（task_id = ts<<32|counter，所以高字节是 unix 秒的高
		// 位 nibble——大约要到 2106 年才可能达到 0xFF00...）。
		waitKey = 0xFF00000000000000 | dataID
	}
	inbox := r.registerInbox(waitKey)
	defer r.unregisterInbox(waitKey)

	// 1) DATA_REQ_NEW。
	reqNew := &datapb.DataReqNewPayload{
		Identity:  &commonpb.AgentIdentity{AgentId: r.agentID},
		TaskId:    oldTaskID,
		DataId:    dataID,
		TotalSize: totalSize,
		Md5:       md5Hex,
		ReqTimes:  reqTimes,
	}
	// 尽力而为：先写一行占位记录，使 DATA_REQ_NEW 与 DATA_REQ_NEW_RESP
	// 之间发生崩溃时仍有足够状态来恢复。store 为 nil（测试）时无操作。
	if r.store != nil && oldTaskID == 0 {
		if err := r.store.Upsert(OngoingTask{
			TaskID: waitKey, DataID: dataID, TotalSize: totalSize, MD5: md5Hex,
			SourcePath: sourcePath, CreateTime: time.Now().Unix(),
		}); err != nil {
			r.log.Warn("ongoing store upsert (placeholder) failed",
				"data_id", dataID, logx.ErrKey, err)
		}
	}
	reqSeq, err := r.sendFrameSeq(protocol.TypeDataReqNew, reqNew)
	if err != nil {
		return fmt.Errorf("send DATA_REQ_NEW: %w", err)
	}
	// 全新会话：记录 SeqID → 占位符 waitKey，使 DATA_REQ_NEW_RESP 能按
	// 请求 SeqID 精确路由到对应 inbox（服务端在响应中回显 SeqID），
	// 避免并发全新会话时响应被投递到错误的占位符。
	if oldTaskID == 0 {
		r.mu.Lock()
		r.newSessionSeq[reqSeq] = waitKey
		r.mu.Unlock()
		defer func() {
			r.mu.Lock()
			delete(r.newSessionSeq, reqSeq)
			r.mu.Unlock()
		}()
	}

	// 2) 等待 DATA_REQ_NEW_RESP。
	resp, err := r.waitFrame(inbox, protocol.TypeDataReqNewResp, r.cfg.ReqNewWaitTimeout)
	if err != nil {
		return fmt.Errorf("wait DATA_REQ_NEW_RESP: %w", err)
	}
	rn := &datapb.DataReqNewRespPayload{}
	if err := proto.Unmarshal(resp.Payload, rn); err != nil {
		return fmt.Errorf("decode DATA_REQ_NEW_RESP: %w", err)
	}

	switch rn.GetStatus() {
	case datapb.SessionStatus_SESSION_STATUS_REQUIRE_FRAGMENT:
		// 继续往下走
	case datapb.SessionStatus_SESSION_STATUS_RESTART:
		if r.store != nil {
			_ = r.store.Delete(waitKey)
		}
		return errRestart
	case datapb.SessionStatus_SESSION_STATUS_FINISH:
		// DataProxy 在前一次进程生命周期中已经组装好该会话，且 finish
		// 窗口仍未关闭；我们已经完成。
		if r.store != nil {
			_ = r.store.Delete(waitKey)
		}
		return nil
	default:
		return fmt.Errorf("unexpected DATA_REQ_NEW_RESP status: %v", rn.GetStatus())
	}

	// 把收件箱的 key 从合成占位符替换为真实 task_id，使后续响应能
	// 落入同一通道。
	serverTaskID := rn.GetTaskId()
	r.rekeyInbox(waitKey, serverTaskID, inbox)
	defer r.unregisterInbox(serverTaskID)

	// 持久化服务端分配的 task_id。
	if r.store != nil {
		if waitKey != serverTaskID {
			if err := r.store.UpdateTaskID(waitKey, serverTaskID); err != nil {
				r.log.Warn("ongoing store update task_id failed",
					"old", waitKey, "new", serverTaskID,
					logx.ErrKey, err)
			}
		}
	}

	// 3) 由 DATA_REQUIRE_FRAG 驱动的分片循环（首片由 REQ_NEW_RESP
	// 字段隐式给出，我们直接复用）。
	offset := rn.GetOffset()
	size := rn.GetSize()
	fragID := rn.GetFragmentId()

	sessionDeadline := time.Now().Add(r.cfg.SessionTimeout)
	for {
		if time.Now().After(sessionDeadline) {
			if r.store != nil {
				_ = r.store.Delete(serverTaskID)
			}
			return fmt.Errorf("session timeout after %s", r.cfg.SessionTimeout)
		}

		if offset+uint64(size) > totalSize {
			if r.store != nil {
				_ = r.store.Delete(serverTaskID)
			}
			return fmt.Errorf("server requested out-of-range fragment: offset=%d size=%d total=%d", offset, size, totalSize)
		}

		uploadBytes := data[offset : offset+uint64(size)]
		upload := &datapb.DataUploadFragPayload{
			Identity:   &commonpb.AgentIdentity{AgentId: r.agentID},
			TaskId:     serverTaskID,
			Offset:     offset,
			Size:       size,
			FragmentId: fragID,
			Data:       uploadBytes,
		}
		if err := r.sendFragmentWithRetry(inbox, upload, serverTaskID); err != nil {
			return err
		}

		// sendFragmentWithRetry 已经消费过响应并把服务器的下一片指令
		// 存进了 outNext。我们通过侧通道读取它，以保持函数签名简洁。
		next := r.nextInstruction(serverTaskID)
		switch next.status {
		case sessionFinish:
			if r.store != nil {
				_ = r.store.Delete(serverTaskID)
			}
			return nil
		case sessionRestart:
			if r.store != nil {
				_ = r.store.Delete(serverTaskID)
			}
			return errRestart
		case sessionRequireNext:
			offset = next.offset
			size = next.size
			fragID = next.fragID
		}
	}
}

// sessionNext 编码一次分片上传后的三种可能结果。
type sessionNextStatus int

const (
	sessionRequireNext sessionNextStatus = iota
	sessionFinish
	sessionRestart
)

type sessionNext struct {
	status sessionNextStatus
	offset uint64
	size   uint32
	fragID uint64
	err    error
}

// nextInstruction 从 session map 中读取并清除待处理的"下一步做什么"。
// 它由 sendFragmentWithRetry 写入。
func (r *LargeReporter) nextInstruction(taskID uint64) sessionNext {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, ok := r.nextByTask[taskID]
	if !ok {
		return sessionNext{status: sessionRestart, err: errors.New("no next instruction recorded")}
	}
	delete(r.nextByTask, taskID)
	return n
}

// recordNext 由 sendFragmentWithRetry 在消费完一次服务端响应后调用。
// 它为调用方 goroutine 暂存"下一步"指令。
func (r *LargeReporter) recordNext(taskID uint64, n sessionNext) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nextByTask == nil {
		r.nextByTask = make(map[uint64]sessionNext)
	}
	r.nextByTask[taskID] = n
}

// sendFragmentWithRetry 上传一个分片并等待服务端的
// DATA_UPLOAD_FRAG_RESP / DATA_REQUIRE_FRAG / DATA_FINISH / DATA_RESTART。
// 超时时最多重传 PerFragmentRetries 次。
func (r *LargeReporter) sendFragmentWithRetry(inbox <-chan *protocol.Frame, upload *datapb.DataUploadFragPayload, taskID uint64) error {
	for attempt := 0; attempt <= r.cfg.PerFragmentRetries; attempt++ {
		if err := r.sendFrame(protocol.TypeDataUploadFrag, upload); err != nil {
			return fmt.Errorf("send DATA_UPLOAD_FRAG: %w", err)
		}

		// 在受控等待时长内，期望收到四种帧类型之一。
		frame, err := r.waitFrameAny(inbox,
			[]protocol.FrameType{
				protocol.TypeDataUploadFragResp,
				protocol.TypeDataRequireFrag,
				protocol.TypeDataFinish,
				protocol.TypeDataRestart,
			},
			r.cfg.PerFragmentTimeout)
		if err != nil {
			// 超时：重传。
			if attempt < r.cfg.PerFragmentRetries {
				atomic.AddUint64(&r.metrics.framesResent, 1)
				r.log.Warn("fragment ack timeout, retransmitting",
					"task_id", taskID, "frag_id", upload.GetFragmentId(),
					"attempt", attempt+1)
				continue
			}
			// 重试预算耗尽——告知服务端（fire-and-forget）。
			r.emitError(taskID, 1999, "fragment retry exhausted")
			return fmt.Errorf("fragment retry exhausted after %d attempts", r.cfg.PerFragmentRetries+1)
		}

		switch frame.Type {
		case protocol.TypeDataFinish:
			r.recordNext(taskID, sessionNext{status: sessionFinish})
			return nil
		case protocol.TypeDataRestart:
			r.recordNext(taskID, sessionNext{status: sessionRestart})
			return nil
		case protocol.TypeDataRequireFrag:
			return r.recordRequiredFragment(taskID, frame)
		case protocol.TypeDataUploadFragResp:
			resp := &datapb.DataUploadFragRespPayload{}
			if err := proto.Unmarshal(frame.Payload, resp); err != nil {
				return fmt.Errorf("decode DATA_UPLOAD_FRAG_RESP: %w", err)
			}
			// 在仅含 ack 的帧中应该是 REQUIRE_NEXT；真正的"去往何处"
			// 可能紧随而来在一个独立的 DATA_REQUIRE_FRAG 帧中。
			// 我们短暂等待一下。
			if resp.GetStatus() == datapb.SessionStatus_SESSION_STATUS_FINISH {
				r.recordNext(taskID, sessionNext{status: sessionFinish})
				return nil
			}
			if resp.GetStatus() == datapb.SessionStatus_SESSION_STATUS_RESTART {
				r.recordNext(taskID, sessionNext{status: sessionRestart})
				return nil
			}
			// REQUIRE_NEXT —— 等待后续的 DATA_REQUIRE_FRAG。
			req, err := r.waitFrame(inbox, protocol.TypeDataRequireFrag, r.cfg.PerFragmentTimeout)
			if err != nil {
				return fmt.Errorf("wait DATA_REQUIRE_FRAG: %w", err)
			}
			return r.recordRequiredFragment(taskID, req)
		}
	}
	return errors.New("unreachable")
}

func (r *LargeReporter) recordRequiredFragment(taskID uint64, frame *protocol.Frame) error {
	requirement := &datapb.DataRequireFragPayload{}
	if err := proto.Unmarshal(frame.Payload, requirement); err != nil {
		return fmt.Errorf("decode DATA_REQUIRE_FRAG: %w", err)
	}
	r.recordNext(taskID, sessionNext{
		status: sessionRequireNext,
		offset: requirement.GetOffset(),
		size:   requirement.GetSize(),
		fragID: requirement.GetFragmentId(),
	})
	return nil
}

// sendFrame 把 payload 编码为指定类型的 protocol.Frame 并写入连接器。
// 方向不变量：拒绝发送任何下行专用帧（规范 frame-protocol-large-data
// §"Agent 拒绝写出下行专用帧"）。
func (r *LargeReporter) sendFrame(frameType protocol.FrameType, payload proto.Message) error {
	_, err := r.sendFrameSeq(frameType, payload)
	return err
}

// sendFrameSeq 与 sendFrame 相同，但返回所分配的 SeqID，供调用方建立
// 请求-响应映射（如全新会话按 SeqID 精确路由响应）。
func (r *LargeReporter) sendFrameSeq(frameType protocol.FrameType, payload proto.Message) (uint32, error) {
	if frameType.IsLargeDataDownlink() {
		r.log.Error("direction violation: agent attempted to send downlink-only frame",
			"type", frameType.String())
		return 0, fmt.Errorf("direction violation: %s is downlink-only", frameType.String())
	}
	bytes, err := proto.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("marshal payload: %w", err)
	}
	seq := uint32(NextSeqID())
	frame := &protocol.Frame{
		Type:    frameType,
		Version: protocol.ProtocolVersion,
		SeqID:   seq,
		Payload: bytes,
	}
	if err := r.conn.SendFrame(frame); err != nil {
		r.conn.TriggerReconnect("large_reporter_send_failed")
		return 0, err
	}
	return seq, nil
}

// emitError 尽力而为地向 gateway 发送一个 0x17 DATA_ERROR 帧。
// 失败仅记录日志，不会向上传播，因为调用方已经处于终态错误路径中。
func (r *LargeReporter) emitError(taskID uint64, errCode int32, errMsg string) {
	payload := &datapb.DataErrorPayload{
		TaskId: taskID, ErrCode: errCode, ErrMsg: errMsg,
	}
	if err := r.sendFrame(protocol.TypeDataError, payload); err != nil {
		r.log.Warn("send DATA_ERROR failed",
			"task_id", taskID, logx.ErrKey, err)
	}
}

// --- 收件箱注册表 ----------------------------------------------------------

// nextByTask 暂存主循环在 sendFragmentWithRetry 返回后读取的"下一步
// 做什么"。我们用 map 而不是返回值，使该状态能跨越处理器边界存活。
//
// 我们把 nextByTask 与 pending 分离为不同的 map，使响应路由逻辑与
// 会话推进逻辑保持解耦。
//
// 该 map 在 recordNext 首次写入时惰性初始化（见下方 recordNext 实现）。
// 在与 pending 相同的 r.mu 保护下读写。

// 下面这个字段通过本文件中的小补丁声明在结构体上，使所有会话状态
// 集中存放，而不必触动上面的结构体定义。
type largeReporterNextMap = map[uint64]sessionNext

// --- 收件箱生命周期 --------------------------------------------------------

// registerInbox 为给定 task_id / 占位符分配一个通道并登记，使入站
// 处理器能据此路由响应。
func (r *LargeReporter) registerInbox(taskID uint64) chan *protocol.Frame {
	ch := make(chan *protocol.Frame, 8) // 小缓冲，避免快速服务器把我们卡住
	r.mu.Lock()
	r.pending[taskID] = ch
	r.mu.Unlock()
	return ch
}

// unregisterInbox 移除通道；缓冲中的帧会被丢弃。
func (r *LargeReporter) unregisterInbox(taskID uint64) {
	r.mu.Lock()
	delete(r.pending, taskID)
	r.mu.Unlock()
}

// rekeyInbox 把占位符 key 替换为服务端分配的 task_id，使后续帧
// （携带 task_id）能找到正确的通道。
func (r *LargeReporter) rekeyInbox(oldID, newID uint64, ch chan *protocol.Frame) {
	r.mu.Lock()
	delete(r.pending, oldID)
	r.pending[newID] = ch
	r.mu.Unlock()
}

// waitFrame 从 inbox 中读取一个期望类型的帧或超时。非期望类型会被
// 原样返回，由调用方决定如何处理（例如 resume 期间收到 RESTART 而
// 非 REQ_NEW_RESP）。
func (r *LargeReporter) waitFrame(inbox <-chan *protocol.Frame, expected protocol.FrameType, timeout time.Duration) (*protocol.Frame, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case f := <-inbox:
		if f.Type != expected && !(expected == protocol.TypeDataReqNewResp && f.Type == protocol.TypeDataRestart) {
			return f, nil // 由调用方决定
		}
		return f, nil
	case <-timer.C:
		return nil, fmt.Errorf("timeout waiting for %s", expected.String())
	}
}

// waitFrameAny 读取一个类型在允许集合中的帧。
func (r *LargeReporter) waitFrameAny(inbox <-chan *protocol.Frame, allowed []protocol.FrameType, timeout time.Duration) (*protocol.Frame, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case f := <-inbox:
			for _, ft := range allowed {
				if f.Type == ft {
					return f, nil
				}
			}
			// 不在允许集合中——丢弃并继续等待（例如对前一片的零星
			// 重复 DATA_REQUIRE_FRAG）。
			r.log.Debug("unexpected frame while waiting, dropping",
				"type", f.Type.String())
		case <-timer.C:
			return nil, fmt.Errorf("timeout waiting for one of %v", allowed)
		}
	}
}

// --- 入站帧处理器 ----------------------------------------------------------

// routeByTaskID 是按 task_id 分发的处理器的通用路径。
// 当某个 task_id 没有已注册的 inbox（例如已完成会话的迟到帧），
// 帧会以 DEBUG 级别被丢弃。
func (r *LargeReporter) routeByTaskID(taskID uint64, frame *protocol.Frame) {
	r.mu.Lock()
	ch := r.pending[taskID]
	r.mu.Unlock()
	if ch == nil {
		r.log.Debug("no inbox for task_id, dropping frame",
			"task_id", taskID,
			"type", frame.Type.String())
		return
	}
	select {
	case ch <- frame:
	default:
		r.log.Warn("inbox full, dropping frame",
			"task_id", taskID,
			"type", frame.Type.String())
	}
}

func (r *LargeReporter) onReqNewResp(frame *protocol.Frame) {
	p := &datapb.DataReqNewRespPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_REQ_NEW_RESP decode failed", logx.ErrKey, err)
		return
	}
	// 对于 resume 响应，载荷中的 task_id 与我们之前注册的 inbox 匹配。
	// 对于全新会话，inbox 以 0xFF 前缀的占位符为 key；我们需要遍历
	// 来找到它。
	r.mu.Lock()
	defer r.mu.Unlock()
	if ch, ok := r.pending[p.GetTaskId()]; ok {
		select {
		case ch <- frame:
		default:
			r.log.Warn("inbox full for reqNewResp", "task_id", p.GetTaskId())
		}
		return
	}
	// 全新会话：优先按请求 SeqID 精确匹配占位符。服务端在 DATA_REQ_NEW_RESP
	// 中回显请求帧的 SeqID，runSession 在发送 DATA_REQ_NEW 时已登记
	// SeqID → 占位符 waitKey 的映射。这样并发全新会话的响应不会串扰。
	if seq := frame.SeqID; seq != 0 {
		if waitKey, ok := r.newSessionSeq[seq]; ok {
			if ch, ok := r.pending[waitKey]; ok {
				select {
				case ch <- frame:
				default:
					r.log.Warn("inbox full for reqNewResp (by seq)", "seq", seq)
				}
				return
			}
		}
	}
	// 兼容回退：旧服务端若未回显 SeqID（seq==0），仍按 0xFF 前缀占位符投递。
	// 单会话场景安全；并发全新会话在旧服务端下无法精确路由（协议限制）。
	for k, ch := range r.pending {
		if k&0xFF00000000000000 == 0xFF00000000000000 {
			select {
			case ch <- frame:
			default:
				r.log.Warn("inbox full for reqNewResp (placeholder)", "placeholder", k)
			}
			return
		}
	}
	r.log.Debug("DATA_REQ_NEW_RESP arrived with no waiter",
		"task_id", p.GetTaskId())
}

func (r *LargeReporter) onRequireFrag(frame *protocol.Frame) {
	p := &datapb.DataRequireFragPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_REQUIRE_FRAG decode failed", logx.ErrKey, err)
		return
	}
	r.routeByTaskID(p.GetTaskId(), frame)
}

func (r *LargeReporter) onUploadFragResp(frame *protocol.Frame) {
	p := &datapb.DataUploadFragRespPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_UPLOAD_FRAG_RESP decode failed", logx.ErrKey, err)
		return
	}
	r.routeByTaskID(p.GetTaskId(), frame)
}

func (r *LargeReporter) onFinish(frame *protocol.Frame) {
	p := &datapb.DataFinishPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_FINISH decode failed", logx.ErrKey, err)
		return
	}
	r.routeByTaskID(p.GetTaskId(), frame)
}

func (r *LargeReporter) onRestart(frame *protocol.Frame) {
	p := &datapb.DataRestartPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_RESTART decode failed", logx.ErrKey, err)
		return
	}
	r.log.Warn("received DATA_RESTART from gateway",
		"task_id", p.GetTaskId(),
		"data_id", p.GetDataId(),
		"reason", p.GetReason())
	if p.GetTaskId() != 0 {
		r.routeByTaskID(p.GetTaskId(), frame)
		return
	}
	// task_id == 0：RESTART 在服务端尚未分配 id 之前到达；
	// 扇出投递给任意占位符 inbox，让等待中的 goroutine 醒来。
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, ch := range r.pending {
		if k&0xFF00000000000000 == 0xFF00000000000000 {
			select {
			case ch <- frame:
			default:
			}
		}
	}
}

func (r *LargeReporter) onError(frame *protocol.Frame) {
	p := &datapb.DataErrorPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		r.log.Warn("DATA_ERROR decode failed", logx.ErrKey, err)
		return
	}
	r.log.Warn("received DATA_ERROR from gateway",
		"task_id", p.GetTaskId(),
		"err_code", p.GetErrCode(),
		"err_msg", p.GetErrMsg())
	// 对 resume 用途而言，把 DATA_ERROR 当作与 DATA_RESTART 等价：
	// 它是该会话的终态错误，因此 reporter 应当解除阻塞。
	if p.GetTaskId() != 0 {
		r.routeByTaskID(p.GetTaskId(), frame)
	}
}

// --- Resume ----------------------------------------------------------------

// Resume 遍历 ongoing_tasks 表并对每行重试。对于每行，它会重新读取源
// 文件（若存在）并重新调用 Report；当 ResumeSkipOnMissing=true 时，
// 源文件缺失的行会被删除。
//
// Resume 是尽力而为的：单条失败仅以 WARN 记录，不会中断扫描。它应当
// 在 cmd/manage-agent/main.go 中、connector 完全建立之后调用一次。
func (r *LargeReporter) Resume(agentDone <-chan struct{}) {
	if r.store == nil {
		return
	}
	rows, err := r.store.All()
	if err != nil {
		r.log.Warn("resume: list ongoing_tasks failed", logx.ErrKey, err)
		return
	}
	for _, row := range rows {
		select {
		case <-agentDone:
			return
		default:
		}
		r.log.Info("resume: retrying ongoing task",
			"task_id", row.TaskID,
			"data_id", row.DataID,
			"source", row.SourcePath)

		if row.SourcePath == "" {
			r.log.Warn("resume: empty source_path, deleting row",
				"task_id", row.TaskID)
			_ = r.store.Delete(row.TaskID)
			continue
		}
		data, err := os.ReadFile(row.SourcePath)
		if err != nil {
			if os.IsNotExist(err) && r.cfg.ResumeSkipOnMissing {
				r.log.Warn("resume: source file missing, deleting row",
					"task_id", row.TaskID,
					"source", row.SourcePath)
				_ = r.store.Delete(row.TaskID)
				continue
			}
			r.log.Warn("resume: read source failed",
				"task_id", row.TaskID,
				"source", row.SourcePath,
				logx.ErrKey, err)
			continue
		}
		if err := r.Report(data, row.DataID, row.SourcePath); err != nil {
			r.log.Warn("resume: Report failed",
				"task_id", row.TaskID,
				"data_id", row.DataID,
				logx.ErrKey, err)
		}
	}
}

// hashMD5 返回 data 的十六进制 MD5。保持包级私有，因为大数据规范是
// 当前唯一的消费者；如果出现更多调用者再提升到共享工具中。
func hashMD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}
