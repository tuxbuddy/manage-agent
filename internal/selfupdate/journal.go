package selfupdate

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oekit/pkg/encoding"
	"github.com/tuxbuddy/manage-agent/internal/protect"
)

// 事件名。取值是运维契约的一部分（journal 与将来的上报都依赖它）。
const (
	EventFetched           = "fetched"
	EventSelected          = "selected"
	EventNoop              = "noop"
	EventDownloading       = "downloading"
	EventVerifyFailed      = "verify_failed"
	EventSignatureRejected = "signature_rejected"
	EventReplaced          = "replaced"
	EventSucceeded         = "succeeded"
	EventRolledBack        = "rolled_back"
	EventBlocked           = "blocked"
	EventDeferred          = "deferred"
)

// Event 是一条升级事件。
type Event struct {
	ID          string    `json:"id"`
	TS          time.Time `json:"ts"`
	Event       string    `json:"event"`
	FromVersion string    `json:"from_version,omitempty"`
	ToVersion   string    `json:"to_version,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	KeyID       string    `json:"key_id,omitempty"`
	Channel     string    `json:"channel,omitempty"`
	Detail      string    `json:"detail,omitempty"`
}

// NewEvent 补齐事件 id 与时间戳。
//
// 事件 id = sha256(版本 + 制品摘要 + 事件名 + 时间戳) 前 16 位，
// 用于上报幂等去重。
func NewEvent(e Event) Event {
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	e.ID = EventID(e)
	return e
}

// EventID 计算事件 id。
func EventID(e Event) string {
	return encoding.Sha256Hex(fmt.Appendf(nil, "%s|%s|%s|%s",
		e.ToVersion, e.SHA256, e.Event, e.TS.UTC().Format(time.RFC3339Nano)))[:16]
}

// Journal 是本地事件流水（JSONL）。
//
// 事件必须先落本地再考虑上报：断网期间升级结果不能丢。
type Journal struct {
	Path string
}

// Append 追加一条事件。
//
// 审计流水可能落在被 chattr +i 锁住的安装目录里（任务通道的 StateDir
// 默认就是二进制同目录），因此整段写入都在可写窗口内执行；普通目录上
// 窗口是纯 no-op。
func (j *Journal) Append(e Event) error {
	if j == nil || j.Path == "" {
		return errors.New("journal: path is required")
	}
	return protect.WithWriteWindow(filepath.Dir(j.Path), nil, func() error {
		if err := os.MkdirAll(filepath.Dir(j.Path), 0o755); err != nil {
			return err
		}
		line, err := json.Marshal(NewEvent(e))
		if err != nil {
			return err
		}
		f, err := os.OpenFile(j.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.Write(append(line, '\n')); err != nil {
			return err
		}
		return f.Sync()
	})
}

// Read 读回全部事件；坏行跳过，不让一条脏数据毁掉整个流水。
func (j *Journal) Read() ([]Event, error) {
	if j == nil || j.Path == "" {
		return nil, errors.New("journal: path is required")
	}
	f, err := os.Open(j.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []Event
	reader := bufio.NewReader(f)
	for {
		line, n, oversized, complete, readErr := readJournalLine(reader, maxJournalLineBytes)
		if n > 0 && !oversized && len(line) > 0 {
			text := strings.TrimSpace(string(line))
			if text != "" {
				var e Event
				if err := json.Unmarshal([]byte(text), &e); err == nil {
					out = append(out, e)
				}
			}
		}
		if readErr != nil {
			return out, readErr
		}
		if n == 0 || !complete {
			break
		}
	}
	return out, nil
}
