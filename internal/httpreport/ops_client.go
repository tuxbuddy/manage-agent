package httpreport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-plugins/sdk"
)

// OpsTask 是控制面下发的运维目标。
type OpsTask struct {
	TargetID   uint64          `json:"target_id"`
	TaskID     uint64          `json:"task_id"`
	Action     string          `json:"action"`
	Payload    json.RawMessage `json:"payload"`
	TimeoutSec int             `json:"timeout_sec"`
}

// OpsReport 是目标执行结果。
type OpsReport struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Result  json.RawMessage `json:"result,omitempty"`
	// Attempt / FencingToken 是幂等去重三元组的后两元（task_id 在 URL 路径里，
	// 见 issue #3），由本地 Outbox 合成；控制面可暂不消费。
	Attempt      int64  `json:"attempt,omitempty"`
	FencingToken string `json:"fencing_token,omitempty"`
}

// OpsTasks 领取本节点待执行目标。
func (c *Client) OpsTasks(ctx context.Context, agentID uint64, limit int) ([]OpsTask, error) {
	return c.opsTasks(ctx, agentID, limit, WorkflowCapabilities{})
}
func (c *Client) opsTasks(ctx context.Context, agentID uint64, limit int, caps WorkflowCapabilities) ([]OpsTask, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/ops-tasks?limit=%d", agentID, limit)
	if active := caps.manifest(); active != "" {
		path += "&workflow_capabilities=" + active
	}
	var payload struct {
		List []OpsTask `json:"list"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &payload); err != nil {
		return nil, err
	}
	return payload.List, nil
}

// ReportOps 回传目标结果。
func (c *Client) ReportOps(ctx context.Context, agentID, targetID uint64, report OpsReport) error {
	path := fmt.Sprintf("/api/v1/agents/%d/ops-tasks/%d/result", agentID, targetID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}

// InventoryPackage / Patch / Plugin / SystemArg 与 manage-service 的清单结构一致。
type InventoryPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Release string `json:"release"`
	Arch    string `json:"arch"`
	Source  string `json:"source"`
}

type InventoryPatch struct {
	Kernel string `json:"kernel"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type InventoryPlugin struct {
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Status       string     `json:"status"`
	Enabled      bool       `json:"enabled"`
	Cron         string     `json:"cron,omitempty"`
	RunOnBoot    bool       `json:"run_on_boot,omitempty"`
	Description  string     `json:"description,omitempty"`
	Running      bool       `json:"running"`
	PID          int        `json:"pid,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
	LastExitCode *int       `json:"last_exit_code,omitempty"`
	LastMessage  string     `json:"last_message,omitempty"`
	// SDKVersion 是插件 manifest 声明的 SDK 协议版本（issue #6）；
	// 0 = 旧版插件（缺省兼容）。
	SDKVersion int `json:"sdk_version,omitempty"`
	// NegotiatedSDKVersion 是最近一次实连握手协商出的协议版本（issue #6）；
	// 0 = legacy（旧 SDK 无握手，或尚未建立过连接）。与 manifest 声明
	// 不一致时控制面能据此发现声明漂移。
	NegotiatedSDKVersion int `json:"negotiated_sdk_version,omitempty"`
	// Capabilities 是插件能力声明（issue #6）：控制面可发现并参与权限判定。
	Capabilities *sdk.Capabilities `json:"capabilities,omitempty"`
}

// PluginController 是 httpreport 需要的插件管理能力，由 internal/plugin.Manager 实现。
// 用接口声明便于测试替换，也避免 httpreport 依赖插件实现细节。
type PluginController interface {
	Snapshot() []plugin.Status
	RunNow(name string) error
	StopNow(name string) error
	SetEnabled(name string, enabled bool) error
	// Reload 从磁盘重读目标插件配置并仅重启该插件（不退出 agent 进程）。
	Reload(name string) error
}

type InventorySystemArg struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// InventoryUser 是主机账号资产（原版主机详情「用户」页签）。
type InventoryUser struct {
	Name      string `json:"name"`
	UID       string `json:"uid"`
	GID       string `json:"gid"`
	Group     string `json:"group"`
	Home      string `json:"home"`
	Shell     string `json:"shell"`
	LastLogin string `json:"last_login"`
}

// InventoryNIC 是一块网卡（原版「网卡」页签）。
type InventoryNIC struct {
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	MTU   int    `json:"mtu"`
	State string `json:"state"`
	IPs   string `json:"ips"`
}

// InventoryDisk 是一个挂载点（原版「磁盘」页签：挂载点 / 总大小 / 剩余 / 文件系统）。
type InventoryDisk struct {
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	Filesystem string `json:"filesystem"`
	TotalBytes uint64 `json:"total_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
}

// InventoryPCIDevice 是一个 PCI 设备（原版「PCI」页签：编号 / 类型 / 厂商）。
type InventoryPCIDevice struct {
	Slot   string `json:"slot"`
	Type   string `json:"type"`
	Vendor string `json:"vendor"`
}

// Inventory 是清单上报载荷。
type Inventory struct {
	WorkflowCapabilities WorkflowCapabilities `json:"workflow_capabilities"`
	OSKernel             string               `json:"os_kernel"`
	CPUCount             int                  `json:"cpu_count"`
	MemoryKB             uint64               `json:"memory_kb"`
	DiskKB               uint64               `json:"disk_kb"`
	Packages             []InventoryPackage   `json:"packages"`
	Patches              []InventoryPatch     `json:"patches"`
	Plugins              []InventoryPlugin    `json:"plugins"`
	SystemArgs           []InventorySystemArg `json:"system_args"`
	// 主机资产四类（原版主机详情页签），采集见 inventory_assets.go。
	Users []InventoryUser      `json:"users"`
	NICs  []InventoryNIC       `json:"nics"`
	Disks []InventoryDisk      `json:"disks"`
	PCI   []InventoryPCIDevice `json:"pci"`
}

// UploadInventory 上报节点清单。
func (c *Client) UploadInventory(ctx context.Context, agentID uint64, inventory Inventory) error {
	path := fmt.Sprintf("/api/v1/agents/%d/inventory", agentID)
	return c.call(ctx, http.MethodPost, path, inventory, nil, nil)
}

// MetricSample 是指标采样点。
type MetricSample struct {
	Metric string            `json:"metric"`
	Value  float64           `json:"value"`
	Tags   map[string]string `json:"tags,omitempty"`
	TS     int64             `json:"ts"`
}

type metricReceipt struct {
	Accepted     *int            `json:"accepted"`
	Inserted     json.RawMessage `json:"inserted"`
	Deduplicated json.RawMessage `json:"deduplicated"`
	Protected    json.RawMessage `json:"replay_protected"`
}

// UploadMetrics 上报指标批次。
func (c *Client) UploadMetrics(ctx context.Context, agentID uint64, samples []MetricSample) error {
	path := fmt.Sprintf("/api/v1/agents/%d/metrics", agentID)
	var ack metricReceipt
	if err := c.call(ctx, http.MethodPost, path, map[string]any{"samples": samples}, nil, &ack); err != nil {
		return err
	}
	// A proxy can terminate with a 2xx and no service envelope. Only
	// acknowledge a whole packet, including any prior receipt matches.
	if ack.Accepted == nil {
		return fmt.Errorf("missing metrics acknowledgement: %w", io.ErrUnexpectedEOF)
	}
	if *ack.Accepted != len(samples) {
		return fmt.Errorf("unexpected metrics acknowledgement: accepted %d, sent %d", *ack.Accepted, len(samples))
	}
	// Older services only returned accepted. Newer services must account for
	// the entire batch in the two non-negative receipt fields.
	if ack.Inserted != nil || ack.Deduplicated != nil || ack.Protected != nil {
		var inserted, deduplicated *int
		if json.Unmarshal(ack.Inserted, &inserted) != nil || json.Unmarshal(ack.Deduplicated, &deduplicated) != nil ||
			inserted == nil || deduplicated == nil || *inserted < 0 || *inserted > len(samples) ||
			*deduplicated != len(samples)-*inserted {
			return fmt.Errorf("inconsistent metrics receipt for %d samples", len(samples))
		}
		if ack.Protected != nil {
			var protected *bool
			if json.Unmarshal(ack.Protected, &protected) != nil || protected == nil || (!*protected && *deduplicated > 0) {
				return errors.New("inconsistent metrics replay flag")
			}
		}
	}
	return nil
}

// DownloadArtifact 下载控制面物料到本地文件。
func (c *Client) DownloadArtifact(ctx context.Context, agentID, artifactID uint64, out io.Writer) error {
	path := fmt.Sprintf("/api/v1/agents/%d/artifacts/%d/download", agentID, artifactID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	if c.agentTokenValue() != "" {
		req.Header.Set("X-Agent-Token", c.agentTokenValue())
	}
	resp, err := c.transfer.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("download artifact: HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	_, err = io.Copy(out, resp.Body)
	return err
}

// UploadedArtifact 是 agent 上传到物料 CAS 的结果。
type UploadedArtifact struct {
	ID     uint64 `json:"id"`
	MD5    string `json:"md5"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// UploadArtifact 把本地文件上传到控制面物料 CAS（file_pull 动作）。
func (c *Client) UploadArtifact(ctx context.Context, agentID uint64, name, filename string,
	reader io.Reader, size int64,
) (*UploadedArtifact, error) {
	pr, pw := io.Pipe()
	writer := multipart.NewWriter(pw)
	// Ensure the pipe reader is always closed so a started writer goroutine
	// (or a failed request setup) cannot leak blocked on pw.Write.
	defer pr.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+fmt.Sprintf("/api/v1/agents/%d/artifacts", agentID), pr)
	if err != nil {
		_ = pw.CloseWithError(err)
		return nil, err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.ContentLength = -1
	if c.agentTokenValue() != "" {
		req.Header.Set("X-Agent-Token", c.agentTokenValue())
	}
	// Start streaming only after the request has been constructed; on setup
	// failure the input reader must never be consumed.
	go func() {
		part, err := writer.CreateFormFile("file", filename)
		if err == nil {
			_, err = io.Copy(part, reader)
		}
		if err == nil {
			err = writer.WriteField("name", name)
		}
		_ = writer.Close()
		_ = pw.CloseWithError(err)
	}()
	resp, err := c.transfer.Do(req)
	if err != nil {
		_ = pw.CloseWithError(err)
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("upload artifact: unexpected response: %s", truncate(string(raw), 200))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.statusCode() != 0 {
		return nil, fmt.Errorf("upload artifact: %s", env.Message)
	}
	var payload struct {
		Artifact UploadedArtifact `json:"artifact"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil {
		return nil, err
	}
	return &payload.Artifact, nil
}
