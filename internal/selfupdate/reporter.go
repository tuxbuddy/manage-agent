package selfupdate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/oekit/pkg/httpjson"

	"github.com/oekit/logx"
)

// Reporter 把 journal 里的自升级事件补报给控制面（规格 §9.3 / M4）。
//
// 实现用「journal + 已上报字节偏移」而不是独立待发队列：journal 本来就是
// 事件的唯一真相源，偏移重放天然幂等（服务端按 (agent_id, event_id) 去重），
// 进程崩溃也不会丢事件 —— 代价只是断网恢复后可能重复上报，由服务端吸收。
type Reporter struct {
	// BaseURL 是控制面地址（control_plane.base_url）。
	BaseURL string
	// AgentID / Token 是构造时的静态身份；Identity 非 nil 时每次上报都
	// 重新取身份 —— 控制面重注册会换 token，静态值会陈旧到永远 401。
	AgentID  uint64
	Token    string
	Identity func() (uint64, string, error)
	// JournalPath 是事件流水；OffsetPath 是已上报字节偏移。
	JournalPath string
	OffsetPath  string
	// Client 为 nil 时用 30s 超时的默认客户端。
	Client *http.Client
	// Interval 是成功后的轮询间隔；缺省 1 分钟。
	Interval time.Duration
	// BatchSize 是单次请求的最大条数；缺省 50（服务端上限 100）。
	BatchSize int
	Log       logx.Logger
}

// NewReporter 构造补报器（缺省值在此兜底）。
func NewReporter(baseURL string, agentID uint64, token, journalPath, offsetPath string, log logx.Logger) *Reporter {
	if log == nil {
		log = logx.Nop()
	}
	return &Reporter{
		BaseURL:     strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		AgentID:     agentID,
		Token:       token,
		Identity:    func() (uint64, string, error) { return agentID, token, nil },
		JournalPath: journalPath,
		OffsetPath:  offsetPath,
		Interval:    time.Minute,
		BatchSize:   50,
		Log:         log,
	}
}

// Run 循环补报：失败指数退避（1m → 30m 封顶），成功回到 Interval。
func (r *Reporter) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	backoff := time.Minute
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		n, err := r.ReportOnce(ctx)
		wait := interval
		if err != nil {
			r.Log.Warn("self-update event report failed", logx.ErrKey, err)
			wait = backoff
			backoff *= 2
			if backoff > 30*time.Minute {
				backoff = 30 * time.Minute
			}
		} else {
			backoff = time.Minute
			if n > 0 {
				r.Log.Info("self-update events reported", "count", n)
			}
		}
		timer.Reset(wait)
	}
}

// ReportOnce 从上次偏移处读取 journal，分批上报，返回本次成功上报的条数。
//
// 推进规则：只有整批 POST 成功后才落偏移 —— 中途失败下次从断点重放；
// 末尾没有换行的半行（写入中）留到下一轮；坏行直接跳过（它永远不会变好）。
func (r *Reporter) ReportOnce(ctx context.Context) (int, error) {
	if r.BaseURL == "" {
		return 0, errors.New("reporter: base url is required")
	}
	agentID, token, err := r.identity()
	if err != nil {
		return 0, err
	}
	if agentID == 0 {
		// 身份还没落盘（首次注册之前）：本轮静默跳过，保持正常轮询节奏，
		// 不进失败退避 —— 注册完成后下一轮就能报。
		return 0, nil
	}
	offset := r.loadOffset()
	f, err := os.Open(r.JournalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Size() < offset {
		// journal 被截断/重建：从头重放（服务端按事件 id 去重），并把重置落盘 ——
		// 否则下一轮文件长回来后又越过偏移，重置就丢了。
		offset = 0
		_ = r.saveOffset(0)
	} else if offset > 0 {
		// 行对齐校验：偏移必须落在行首（前一字节是换行）。不对齐说明 journal
		// 被外部改写过（logrotate 之类），从头重放比错位跳读安全。
		var one [1]byte
		if _, err := f.ReadAt(one[:], offset-1); err == nil && one[0] != '\n' {
			offset = 0
			_ = r.saveOffset(0)
		}
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}

	batchSize := r.BatchSize
	if batchSize <= 0 {
		batchSize = 50
	}
	reader := bufio.NewReader(f)
	consumed := offset
	reported := 0
	batch := make([]Event, 0, batchSize)
	flush := func() error {
		if len(batch) == 0 {
			// 只有坏行/超长行被跳过时也要把偏移落盘，避免每轮重扫同一段脏数据。
			if consumed != offset {
				if err := r.saveOffset(consumed); err != nil {
					return err
				}
				offset = consumed
			}
			return nil
		}
		if err := r.postEvents(ctx, agentID, token, batch); err != nil {
			return err
		}
		reported += len(batch)
		batch = batch[:0]
		if err := r.saveOffset(consumed); err != nil {
			return err
		}
		offset = consumed
		return nil
	}
	for {
		line, n, oversized, complete, readErr := readJournalLine(reader, maxJournalLineBytes)
		if n > 0 && !complete {
			// 尾部半行：journal 还在写，留到下一轮。
			break
		}
		if n > 0 {
			if oversized {
				// 超长脏行：丢弃内容但推进偏移，内存占用有上界。
				consumed += n
			} else {
				var e Event
				if jsonErr := json.Unmarshal(line, &e); jsonErr != nil || e.ID == "" {
					// 坏行永远好不了：跳过并推进，避免卡死在同一条脏数据上。
					consumed += n
				} else {
					batch = append(batch, e)
					consumed += n
					if len(batch) >= batchSize {
						if err := flush(); err != nil {
							return reported, err
						}
					}
				}
			}
		}
		if readErr != nil {
			return reported, readErr
		}
		if n == 0 {
			break
		}
	}
	if err := flush(); err != nil {
		return reported, err
	}
	return reported, nil
}

// maxJournalLineBytes 单行 journal 的内存上限；超长行只计数不保留内容。
const maxJournalLineBytes = 1 << 20

// readJournalLine 逐行读取且内存有界：单行超过 max 时丢弃内容，但继续读到
// 换行/EOF 并返回该行总字节数，供调用方推进偏移。complete=false 表示读到
// EOF 仍未遇到换行（尾部半行，需留到下一轮）。
func readJournalLine(r *bufio.Reader, max int) (line []byte, consumed int64, oversized, complete bool, err error) {
	for {
		frag, readErr := r.ReadSlice('\n')
		if len(frag) > 0 {
			consumed += int64(len(frag))
			if !oversized {
				if len(line)+len(frag) > max {
					oversized = true
					line = nil
				} else {
					line = append(line, frag...)
				}
			}
			if frag[len(frag)-1] == '\n' {
				return line, consumed, oversized, true, nil
			}
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return line, consumed, oversized, false, nil
			}
			return line, consumed, oversized, false, readErr
		}
		if len(frag) == 0 {
			return line, consumed, oversized, false, io.EOF
		}
	}
}

// postEvents POST 一批事件；非 2xx 视为失败（偏移不推进）。
func (r *Reporter) postEvents(ctx context.Context, agentID uint64, token string, events []Event) error {
	payload, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/api/v1/agents/%d/self-update-events", r.BaseURL, agentID)
	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := httpjson.DoRaw(ctx, client, httpjson.Request{
		Method: http.MethodPost,
		URL:    url,
		Body:   payload,
		Header: func(h http.Header) {
			h.Set("Content-Type", "application/json")
			if token != "" {
				h.Set("X-Agent-Token", token)
			}
		},
	}, 512)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("report events: status %d: %s", resp.StatusCode, strings.TrimSpace(string(resp.Body)))
	}
	return nil
}

// identity 返回当前身份；未设置 Identity 时回落到构造时的静态值。
func (r *Reporter) identity() (uint64, string, error) {
	if r.Identity != nil {
		return r.Identity()
	}
	return r.AgentID, r.Token, nil
}

// loadOffset 读取已上报偏移；缺失/损坏按 0 处理（重放是安全的）。
func (r *Reporter) loadOffset() int64 {
	raw, err := os.ReadFile(r.OffsetPath)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// saveOffset 原子落盘偏移。
func (r *Reporter) saveOffset(off int64) error {
	if r.OffsetPath == "" {
		return errors.New("reporter: offset path is required")
	}
	if err := os.MkdirAll(filepath.Dir(r.OffsetPath), 0o755); err != nil {
		return err
	}
	tmp := r.OffsetPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(off, 10)), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.OffsetPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
