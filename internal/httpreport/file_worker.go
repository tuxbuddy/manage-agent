// file_worker.go 主机文件管理（只读）agent 侧执行器：
//
//   - 轮询 /api/v1/agents/:id/file-work 领取文件请求（list / stat / read / download）；
//   - 所有路径按 file_root 重新落地（裸机 "/"，k8s 容器挂载宿主根 "/host"），
//     请求路径是宿主机绝对路径语义；任何 `..` 段在请求顶层即拒绝；
//   - 符号链接逐段手动解析：绝对目标按 file_root 重新落地（宿主机的
//     /etc/localtime -> /usr/share/zoneinfo/... 不能按容器根打开），相对目标
//     相对链接所在目录解析；越出根即拒绝；最多 40 跳；最终打开用 O_NOFOLLOW；
//   - 内置拒绝清单（/proc /sys /dev /var/lib/kubelet /var/lib/docker
//     /var/lib/containerd）按解析后的逻辑路径匹配，另可由 file_deny_paths 追加；
//   - 只读：没有写路径代码；download 分块回传（256 KiB/块），末块带总大小与 sha256。
package httpreport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/oekit/logx"
)

const (
	defaultFilePollInterval = time.Second
	minFilePollInterval     = 200 * time.Millisecond
	fileWorkLimit           = 10
	filePollFailLogEvery    = 20

	// fileListMaxEntries 单次 list 返回条目上限，超出置 truncated。
	fileListMaxEntries = 2000
	// fileReadDefaultBytes / fileReadMaxBytes 文本预览缺省与上限。
	fileReadDefaultBytes = 64 << 10
	fileReadMaxBytes     = 256 << 10
	// fileSniffBytes 二进制判定读取的文件头长度（含 NUL 即判 binary）。
	fileSniffBytes = 8 << 10
	// fileChunkSize 下载分块大小。
	fileChunkSize = 256 << 10
	// fileMaxSymlinkHops 符号链接解析最大跳数。
	fileMaxSymlinkHops = 40
	// fileDownloadDefaultMax / fileDownloadHardMax 下载上限缺省与硬上限。
	fileDownloadDefaultMax = 64 << 20
	fileDownloadHardMax    = 512 << 20
)

// defaultFileDenyPaths 内置拒绝路径（宿主机逻辑路径前缀，不可通过配置移除）。
var defaultFileDenyPaths = []string{
	"/proc",
	"/sys",
	"/dev",
	"/var/lib/kubelet",
	"/var/lib/docker",
	"/var/lib/containerd",
}

// fileErr 带错误码的文件错误（映射为回执的 error_code）。
type fileErr struct {
	code string
	msg  string
}

func (e *fileErr) Error() string { return e.msg }

var (
	errFileInvalidPath = &fileErr{code: "invalid_path", msg: "invalid path"}
	errFileDenied      = &fileErr{code: "denied_by_policy", msg: "path is denied by policy"}
	errFileNotRegular  = &fileErr{code: "not_regular", msg: "not a regular file"}
	errFileTooLarge    = &fileErr{code: "too_large", msg: "file exceeds the download size limit"}
)

// 对外结构（JSON 契约与设计文档一致）。
type fileListArgs struct {
	Q     string `json:"q,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

type fileReadArgs struct {
	Offset int64 `json:"offset,omitempty"`
	Limit  int64 `json:"limit,omitempty"`
}

type fileEntry struct {
	Name          string    `json:"name"`
	Type          string    `json:"type"` // dir | file | symlink | other
	Size          int64     `json:"size"`
	Mode          string    `json:"mode"`
	UID           uint32    `json:"uid"`
	GID           uint32    `json:"gid"`
	Mtime         time.Time `json:"mtime"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
}

type fileListResult struct {
	Path      string      `json:"path"`
	Entries   []fileEntry `json:"entries"`
	Truncated bool        `json:"truncated"`
}

type fileStatResult struct {
	fileEntry
	Path string `json:"path"`
}

type fileReadResult struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Offset    int64  `json:"offset"`
	Encoding  string `json:"encoding"` // utf-8 | binary
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}

type fileWorker struct {
	client      *Client
	agentID     func() uint64
	root        string
	deny        []string
	maxDownload int64
	log         logx.Logger

	interval     time.Duration
	idleInterval time.Duration
	lastEmpty    bool
	pollFails    int

	// reportFn 供测试替换回执通道；nil 时走 client.ReportFileResult。
	reportFn func(ctx context.Context, agentID uint64, rep FileResultReport) error
}

func (w *fileWorker) report(ctx context.Context, agentID uint64, rep FileResultReport) error {
	if w.reportFn != nil {
		return w.reportFn(ctx, agentID, rep)
	}
	return w.client.ReportFileResult(ctx, agentID, rep)
}

func newFileWorker(client *Client, agentID func() uint64, root string, extraDeny []string,
	maxDownload int64, log logx.Logger,
) *fileWorker {
	root = filepath.Clean(strings.TrimSpace(root))
	if root == "" {
		root = "/"
	}
	deny := make([]string, 0, len(defaultFileDenyPaths)+len(extraDeny))
	deny = append(deny, defaultFileDenyPaths...)
	for _, p := range extraDeny {
		p = strings.TrimSpace(p)
		if p == "" || !strings.HasPrefix(p, "/") {
			continue
		}
		deny = append(deny, path.Clean(p))
	}
	if maxDownload <= 0 {
		maxDownload = fileDownloadDefaultMax
	}
	if maxDownload > fileDownloadHardMax {
		maxDownload = fileDownloadHardMax
	}
	return &fileWorker{
		client: client, agentID: agentID, root: root, deny: deny,
		maxDownload: maxDownload, log: log,
		interval: defaultFilePollInterval, idleInterval: 3 * time.Second,
	}
}

// setPollOptions 配置快/空闲轮询周期，须在 loop 启动前调用。
func (w *fileWorker) setPollOptions(interval, idle time.Duration) {
	if interval > 0 {
		w.interval = interval
	}
	w.idleInterval = idle
}

func (w *fileWorker) loop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		w.tick(ctx)
		base := w.interval
		if w.lastEmpty && w.idleInterval > 0 {
			base = w.idleInterval
		}
		if base < minFilePollInterval {
			base = minFilePollInterval
		}
		timer := time.NewTimer(jitterInterval(base))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (w *fileWorker) tick(ctx context.Context) {
	agentID := w.agentID()
	if agentID == 0 {
		return
	}
	work, err := w.client.FileWork(ctx, agentID, fileWorkLimit)
	if err != nil {
		w.pollFails++
		if w.pollFails == 1 || w.pollFails%filePollFailLogEvery == 0 {
			w.log.Warn("file work poll failed", logx.ErrKey, err)
		}
		return
	}
	w.pollFails = 0
	w.lastEmpty = len(work.Requests) == 0
	for _, req := range work.Requests {
		w.handleRequest(ctx, agentID, req)
	}
}

func (w *fileWorker) handleRequest(ctx context.Context, agentID uint64, req FileWorkRequest) {
	var (
		result any
		err    error
	)
	switch req.Op {
	case "list":
		result, err = w.list(req.Path, req.Args)
	case "stat":
		result, err = w.stat(req.Path)
	case "read":
		result, err = w.read(req.Path, req.Args)
	case "download":
		if derr := w.download(ctx, agentID, req); derr != nil {
			w.reportFileError(ctx, agentID, req.ID, derr)
		}
		return
	default:
		err = &fileErr{code: "io_error", msg: "unsupported file op: " + req.Op}
	}
	if err != nil {
		w.reportFileError(ctx, agentID, req.ID, err)
		return
	}
	if rerr := w.report(ctx, agentID, FileResultReport{
		RequestID: req.ID, Status: "done", Result: result,
	}); rerr != nil {
		w.log.Warn("file result report failed", "request_id", req.ID, "op", req.Op, logx.ErrKey, rerr)
	}
}

func (w *fileWorker) reportFileError(ctx context.Context, agentID, requestID uint64, err error) {
	status, code, msg := classifyFileError(err)
	if rerr := w.report(ctx, agentID, FileResultReport{
		RequestID: requestID, Status: status, ErrorCode: code, Error: msg,
	}); rerr != nil {
		w.log.Warn("file error report failed", "request_id", requestID, logx.ErrKey, rerr)
	}
}

func classifyFileError(err error) (status, code, msg string) {
	status, code, msg = "failed", "io_error", err.Error()
	var fe *fileErr
	switch {
	case errors.As(err, &fe):
		code, msg = fe.code, fe.msg
		if code == "denied_by_policy" {
			status = "denied"
		}
	case errors.Is(err, fs.ErrNotExist):
		code = "not_found"
		msg = "path does not exist"
	case errors.Is(err, fs.ErrPermission):
		code = "denied_by_policy"
		status = "denied"
		msg = "permission denied"
	}
	return status, code, msg
}

// splitLogicalPath 校验并拆分宿主机绝对路径：必须以 / 开头，拒绝 NUL 与任何 .. 段。
func splitLogicalPath(p string) ([]string, error) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return nil, &fileErr{code: "invalid_path", msg: "path must be absolute"}
	}
	if strings.ContainsRune(p, 0) {
		return nil, &fileErr{code: "invalid_path", msg: "path contains NUL"}
	}
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			return nil, &fileErr{code: "invalid_path", msg: "path must not contain .."}
		}
		out = append(out, seg)
	}
	return out, nil
}

func joinLogical(segs []string) string {
	if len(segs) == 0 {
		return "/"
	}
	return "/" + strings.Join(segs, "/")
}

func (w *fileWorker) isDenied(logical string) bool {
	for _, p := range w.deny {
		if p == "/" {
			continue
		}
		if logical == p || strings.HasPrefix(logical, p+"/") {
			return true
		}
	}
	return false
}

// resolve 把宿主机逻辑路径解析为 (容器内路径, 解析后的逻辑路径)：
// 逐段 Lstat，遇到符号链接手动重落地（绝对目标从根开始、相对目标相对链接目录），
// 越出根 / 超过跳数上限 / 命中拒绝清单一律拒绝。路径不存在时返回拼好的目标路径，
// 由调用方 Lstat/Open 报 not_found。
func (w *fileWorker) resolve(logical string) (container, resolvedLogical string, err error) {
	segs, err := splitLogicalPath(logical)
	if err != nil {
		return "", "", err
	}
	if w.isDenied(joinLogical(segs)) {
		return "", "", errFileDenied
	}
	stack := make([]string, 0, len(segs))
	pending := append([]string(nil), segs...)
	hops := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return "", "", errFileDenied
			}
			stack = stack[:len(stack)-1]
			continue
		}
		parts := make([]string, 0, len(stack)+2)
		parts = append(parts, w.root)
		parts = append(parts, stack...)
		parts = append(parts, name)
		candidate := filepath.Join(parts...)
		fi, lerr := os.Lstat(candidate)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrNotExist) {
				// 剩下的路径未落地：直接拼出目标，交给调用方报告 not_found。
				stack = append(stack, name)
				for _, rest := range pending {
					switch rest {
					case "", ".":
						continue
					case "..":
						if len(stack) == 0 {
							return "", "", errFileDenied
						}
						stack = stack[:len(stack)-1]
					default:
						stack = append(stack, rest)
					}
				}
				break
			}
			return "", "", lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > fileMaxSymlinkHops {
				return "", "", &fileErr{code: "denied_by_policy", msg: "too many symbolic links"}
			}
			target, rerr := os.Readlink(candidate)
			if rerr != nil {
				return "", "", rerr
			}
			tsegs := strings.Split(target, "/")
			if strings.HasPrefix(target, "/") {
				// 宿主机绝对链接：从 file_root 重新落地，而不是容器根。
				stack = stack[:0]
			}
			next := make([]string, 0, len(tsegs)+len(pending))
			next = append(next, tsegs...)
			next = append(next, pending...)
			pending = next
			continue
		}
		stack = append(stack, name)
	}
	resolvedLogical = joinLogical(stack)
	if w.isDenied(resolvedLogical) {
		return "", "", errFileDenied
	}
	parts := make([]string, 0, len(stack)+1)
	parts = append(parts, w.root)
	parts = append(parts, stack...)
	container = filepath.Join(parts...)
	if container != w.root && !strings.HasPrefix(container, w.root+string(filepath.Separator)) {
		return "", "", errFileDenied
	}
	return container, resolvedLogical, nil
}

func fileTypeOf(mode os.FileMode) string {
	switch {
	case mode.IsDir():
		return "dir"
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode.IsRegular():
		return "file"
	default:
		return "other"
	}
}

func entryFromInfo(name string, fi os.FileInfo) fileEntry {
	e := fileEntry{
		Name:  name,
		Type:  fileTypeOf(fi.Mode()),
		Size:  fi.Size(),
		Mode:  fmt.Sprintf("%04o", uint32(fi.Mode().Perm())),
		Mtime: fi.ModTime().UTC(),
	}
	if e.Type == "dir" {
		e.Size = 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		e.UID = st.Uid
		e.GID = st.Gid
	}
	return e
}

func decodeArgs(raw json.RawMessage, out any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &fileErr{code: "invalid_path", msg: "invalid request args: " + err.Error()}
	}
	return nil
}

func (w *fileWorker) list(requestPath string, rawArgs json.RawMessage) (*fileListResult, error) {
	var args fileListArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	container, logical, err := w.resolve(requestPath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(container)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &fileErr{code: "not_regular", msg: "path is not a directory"}
	}
	limit := args.Limit
	if limit <= 0 || limit > fileListMaxEntries {
		limit = fileListMaxEntries
	}
	q := strings.ToLower(strings.TrimSpace(args.Q))
	des, err := os.ReadDir(container)
	if err != nil {
		return nil, err
	}
	var dirs, others []fileEntry
	for _, de := range des {
		name := de.Name()
		if q != "" && !strings.Contains(strings.ToLower(name), q) {
			continue
		}
		info, ierr := de.Info()
		if ierr != nil {
			continue
		}
		entry := entryFromInfo(name, info)
		if entry.Type == "symlink" {
			if target, rerr := os.Readlink(filepath.Join(container, name)); rerr == nil {
				entry.SymlinkTarget = target
			}
		}
		if entry.Type == "dir" {
			dirs = append(dirs, entry)
		} else {
			others = append(others, entry)
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Name < dirs[j].Name })
	sort.Slice(others, func(i, j int) bool { return others[i].Name < others[j].Name })
	total := len(dirs) + len(others)
	truncated := total > limit
	entries := make([]fileEntry, 0, min(total, limit))
	for _, e := range dirs {
		if len(entries) >= limit {
			break
		}
		entries = append(entries, e)
	}
	for _, e := range others {
		if len(entries) >= limit {
			break
		}
		entries = append(entries, e)
	}
	return &fileListResult{Path: logical, Entries: entries, Truncated: truncated}, nil
}

func (w *fileWorker) stat(requestPath string) (*fileStatResult, error) {
	container, logical, err := w.resolve(requestPath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(container)
	if err != nil {
		return nil, err
	}
	name := path.Base(logical)
	if logical == "/" {
		name = "/"
	}
	return &fileStatResult{fileEntry: entryFromInfo(name, fi), Path: logical}, nil
}

// openRegular 以 O_NOFOLLOW 打开已解析的常规文件（拒绝尾段符号链接与特殊文件）。
func openRegular(container string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(container, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errFileNotRegular
	}
	return f, fi, nil
}

func (w *fileWorker) read(requestPath string, rawArgs json.RawMessage) (*fileReadResult, error) {
	var args fileReadArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return nil, err
	}
	container, logical, err := w.resolve(requestPath)
	if err != nil {
		return nil, err
	}
	f, fi, err := openRegular(container)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	size := fi.Size()
	offset := args.Offset
	if offset < 0 {
		offset = 0
	}
	limit := args.Limit
	if limit <= 0 {
		limit = fileReadDefaultBytes
	}
	if limit > fileReadMaxBytes {
		limit = fileReadMaxBytes
	}
	out := &fileReadResult{Path: logical, Size: size, Offset: offset, Encoding: "utf-8"}
	if offset > size {
		offset = size
		out.Offset = offset
		return out, nil
	}

	// 二进制判定固定看文件头。
	headLen := int64(fileSniffBytes)
	if headLen > size {
		headLen = size
	}
	if headLen > 0 {
		head := make([]byte, headLen)
		n, rerr := f.ReadAt(head, 0)
		if rerr != nil && rerr != io.EOF {
			return nil, rerr
		}
		head = head[:n]
		if bytes.IndexByte(head, 0) >= 0 {
			out.Encoding = "binary"
			return out, nil
		}
	}

	readLen := limit
	if remain := size - offset; readLen > remain {
		readLen = remain
	}
	buf := make([]byte, readLen)
	n, rerr := f.ReadAt(buf, offset)
	if rerr != nil && rerr != io.EOF {
		return nil, rerr
	}
	buf = buf[:n]
	if utf8.Valid(buf) {
		out.Content = string(buf)
	} else {
		out.Content = string(trimIncompleteUTF8Tail(buf))
	}
	out.Truncated = offset+int64(len(out.Content)) < size
	return out, nil
}

// download 流式读取并按 256 KiB 分块回传；末块带 total_size 与 sha256。
func (w *fileWorker) download(ctx context.Context, agentID uint64, req FileWorkRequest) error {
	container, _, err := w.resolve(req.Path)
	if err != nil {
		return err
	}
	f, fi, err := openRegular(container)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > w.maxDownload {
		return &fileErr{code: "too_large",
			msg: fmt.Sprintf("file size %d exceeds download limit %d bytes", fi.Size(), w.maxDownload)}
	}

	readNext := func() ([]byte, error) {
		buf := make([]byte, fileChunkSize)
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			return buf[:n], nil
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			return nil, nil
		}
		return nil, rerr
	}

	hasher := sha256.New()
	var total int64
	emit := func(seq int, data []byte, last bool) error {
		rep := FileResultReport{
			RequestID: req.ID,
			Status:    "done",
			Chunk:     &FileChunkReport{Seq: seq, Data: data, Last: last},
		}
		if last {
			rep.TotalSize = total
			rep.SHA256 = hex.EncodeToString(hasher.Sum(nil))
		}
		return w.report(ctx, agentID, rep)
	}

	cur, err := readNext()
	if err != nil {
		return err
	}
	if cur == nil {
		// 空文件：单个空末块，sha256 为空串摘要。
		return emit(0, []byte{}, true)
	}
	seq := 0
	for {
		next, rerr := readNext()
		if rerr != nil {
			return rerr
		}
		hasher.Write(cur)
		total += int64(len(cur))
		last := len(next) == 0
		if err := emit(seq, cur, last); err != nil {
			return err
		}
		seq++
		if last {
			return nil
		}
		cur = next
	}
}
