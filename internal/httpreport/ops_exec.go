package httpreport

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
	"github.com/tuxbuddy/manage-plugins/policy"
	"gopkg.in/yaml.v3"
)

type configPushPayload struct {
	Files    []NodeConfigFile `json:"files"`
	Commands []string         `json:"commands"`
}

type configFetchPayload struct {
	Paths []string `json:"paths"`
}

type upgradePayload struct {
	ArtifactID uint64 `json:"artifact_id"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Version    string `json:"version"`
	// Signature / KeyID 是 issue #4 的签名契约：控制面用 ed25519 私钥对
	// upgrade.CanonicalUpgradePayload 的确定性序列化签名。缺省时按
	// 「未签名」处理；节点配置了公钥集合（或 upgrade_require_signature）
	// 即强制要求并校验。
	Signature string `json:"signature,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
}

type runArtifactPayload struct {
	ArtifactID  uint64            `json:"artifact_id"`
	URL         string            `json:"url"`
	SHA256      string            `json:"sha256"`
	Filename    string            `json:"filename"`
	Args        []string          `json:"args"`
	Env         map[string]string `json:"env"`
	Interpreter string            `json:"interpreter"`
	TimeoutSec  int               `json:"timeout_sec"`
}

type packageInstallPayload struct {
	Packages []string `json:"packages"`
	Action   string   `json:"action"`
}

var packageNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+@/-]*$`)

// executeOpsTask 执行一个运维目标。restartAfter=true 表示报告成功后应退出进程，
// 由 systemd / supervisor 拉起。
// 执行前先过节点本地策略（manage-agent#29）：动作黑名单、命令黑白名单、
// 超时上限与路径限制；不满足即拒绝执行，并以 status="denied" 的
// OpsReport 回执，控制面据此区分「节点拒了」与「执行失败」。
func executeOpsTask(ctx context.Context, cfg config.ControlPlaneConfig, dataDir string,
	task OpsTask, client *Client, agentID uint64, log logx.Logger, plugins PluginController,
	pol *policy.Engine,
) (OpsReport, bool) {
	if d := pol.CheckAction(task.Action); !d.Allowed {
		log.Warn("ops task denied by local policy",
			"target_id", task.TargetID, "action", task.Action, "reason", d.Reason)
		return deniedOps(d), false
	}
	timeout := time.Duration(task.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	if d := pol.CheckTimeout(timeout); !d.Allowed {
		log.Warn("ops task denied by local policy",
			"target_id", task.TargetID, "action", task.Action, "reason", d.Reason)
		return deniedOps(d), false
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var report OpsReport
	var restartAfter bool
	switch task.Action {
	case "restart":
		if !cfg.AllowRestart {
			return OpsReport{Status: "failed", Message: "restart is disabled by control_plane.allow_restart"}, false
		}
		report, restartAfter = OpsReport{Status: "success", Message: "restart scheduled",
			Result: json.RawMessage(`{"restart":true}`)}, true
	case "upgrade":
		report, restartAfter = executeUpgrade(runCtx, cfg, dataDir, task, client, agentID, log)
	case "config_push":
		report, restartAfter = executeConfigPush(runCtx, cfg, task, pol)
	case "config_fetch":
		report, restartAfter = executeConfigFetch(runCtx, cfg, task, pol)
	case "run_artifact":
		report, restartAfter = executeRunArtifact(runCtx, cfg, dataDir, task, client, agentID, log, pol)
	case "package_install":
		report, restartAfter = executePackageInstall(runCtx, cfg, task, pol)
	case "patch_apply":
		report, restartAfter = executePatchApply(runCtx, cfg, task, pol)
	case "reboot":
		report, restartAfter = executeReboot(runCtx, cfg, task, pol)
	case "file_distribute":
		report, restartAfter = executeFileDistribute(runCtx, cfg, dataDir, task, client, agentID, log, pol)
	case "file_pull":
		report, restartAfter = executeFilePull(runCtx, dataDir, task, client, agentID, log, pol)
	case "plugin_action":
		report, restartAfter = executePluginAction(ctx, cfg, dataDir, task, client, agentID, plugins, log)
	default:
		return OpsReport{Status: "failed", Message: "unsupported action: " + task.Action}, false
	}
	if report.Status == OpsStatusDenied {
		log.Warn("ops task denied by local policy",
			"target_id", task.TargetID, "action", task.Action, "message", report.Message)
	}
	return report, restartAfter
}

// OpsStatusDenied 表示运维动作被节点本地策略拒绝（manage-agent#29）。
// Message 携带 "DENIED_BY_LOCAL_POLICY: <原因>: <详情>"。
const OpsStatusDenied = "denied"

// deniedOps 构造策略拒绝的 OpsReport。
func deniedOps(d policy.Decision) OpsReport {
	return OpsReport{Status: OpsStatusDenied, Message: d.Message()}
}

type pluginActionPayload struct {
	Plugin     string `json:"plugin"`
	Action     string `json:"action"`
	ArtifactID uint64 `json:"artifact_id"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Filename   string `json:"filename"`
	Config     string `json:"config"`
	Enable     bool   `json:"enable"`
	// CertificateID 是控制面签发的 relay 证书记录 ID（manage-service#81）：
	// agent 凭接入令牌到控制面拉取证书包并落盘到 <data_dir>/relay/tls/，
	// 随后把实际 TLS 路径注入下发的 relay 配置后再合并写回。
	CertificateID uint64 `json:"certificate_id,omitempty"`
}

var pluginNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// executePluginAction 是新增的插件管理控制面契约：
// list/status/run/stop/enable/disable/install/uninstall。
// 默认关闭，需显式设置 control_plane.allow_plugin_management。
func executePluginAction(ctx context.Context, cfg config.ControlPlaneConfig, dataDir string,
	task OpsTask, client *Client, agentID uint64, plugins PluginController, log logx.Logger,
) (OpsReport, bool) {
	if plugins == nil {
		return failed("plugin manager is not available (no plugin config directory)")
	}
	if !cfg.AllowPluginManagement {
		return failed("plugin management is disabled by control_plane.allow_plugin_management")
	}
	var payload pluginActionPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid plugin_action payload: " + err.Error())
	}
	action := strings.TrimSpace(payload.Action)
	name := strings.TrimSpace(payload.Plugin)
	if action == "" {
		return failed("plugin_action requires action")
	}
	if action != "list" && action != "status" && name == "" {
		return failed("plugin_action requires plugin")
	}
	if action == "install" || action == "uninstall" {
		if !pluginNamePattern.MatchString(name) {
			return failed("invalid plugin name")
		}
	}
	switch action {
	case "list", "status":
	case "install":
		return executePluginInstall(ctx, cfg, dataDir, name, payload, client, agentID, log)
	case "uninstall":
		return executePluginUninstall(cfg, dataDir, name)
	case "configure":
		return executePluginConfigure(ctx, cfg, dataDir, name, payload, client, agentID, plugins)
	case "run":
		if err := plugins.RunNow(name); err != nil {
			return failed(err.Error())
		}
	case "stop":
		if err := plugins.StopNow(name); err != nil {
			return failed(err.Error())
		}
	case "enable":
		if err := plugins.SetEnabled(name, true); err != nil {
			return failed(err.Error())
		}
	case "disable":
		if err := plugins.SetEnabled(name, false); err != nil {
			return failed(err.Error())
		}
	default:
		return failed("unsupported plugin action: " + action)
	}
	snapshot := plugins.Snapshot()
	result, err := json.Marshal(map[string]any{"plugins": snapshot})
	if err != nil {
		return failed("encode plugin snapshot: " + err.Error())
	}
	return OpsReport{Status: "success", Message: "plugin action " + action + " completed",
		Result: result}, false
}

// executePluginConfigure 把控制面下发的 YAML 合并进既有插件清单（保留
// name/exec_path 等清单字段，仅覆盖/追加下发键，例如 enable 与插件的
// 自定义配置段），原子写回后通过 plugins.Reload 仅热重载目标插件
// （进程内重启该插件，不退出 agent 进程，避免 kubelet 重启退避）；
// 若证书包已落盘且合并后的插件配置与既有配置语义一致（典型场景：控制面
// 续签/轮换 relay 证书，清单路径不变），则连插件重启都不需要——relay 插件
// 每次握手热加载证书文件。
// 返回 restartAfter=false：configure 不再要求 agent 进程退出重启。
func executePluginConfigure(ctx context.Context, cfg config.ControlPlaneConfig, dataDir, name string,
	payload pluginActionPayload, client *Client, agentID uint64, plugins PluginController,
) (OpsReport, bool) {
	if strings.TrimSpace(cfg.PluginsConfDir) == "" {
		return failed("plugins_conf_dir is not configured")
	}
	if strings.TrimSpace(payload.Config) == "" {
		return failed("plugin configure requires config (YAML)")
	}
	configPath := filepath.Join(cfg.PluginsConfDir, name+".yaml")
	existing, err := os.ReadFile(configPath)
	if err != nil {
		return failed("plugin config not found (install the plugin first): " + err.Error())
	}
	incoming := []byte(payload.Config)
	var certMeta map[string]any
	if payload.CertificateID != 0 {
		if name != "relay" {
			return failed("certificate_id is only supported for relay plugin")
		}
		if client == nil {
			return failed("control plane client is unavailable for relay certificate fetch")
		}
		bundle, fetchErr := client.RelayCertificate(ctx, agentID, payload.CertificateID)
		if fetchErr != nil {
			return failed("fetch relay certificate: " + fetchErr.Error())
		}
		tlsDir, writeErr := installRelayCertificateFiles(dataDir, bundle)
		if writeErr != nil {
			return failed("install relay certificate: " + writeErr.Error())
		}
		incoming, err = injectRelayTLSPaths(incoming, tlsDir, strings.TrimSpace(bundle.CRLPEM) != "")
		if err != nil {
			return failed("rewrite relay TLS paths: " + err.Error())
		}
		certMeta = map[string]any{
			"certificate_dir":         tlsDir,
			"certificate_serial":      bundle.Serial,
			"certificate_fingerprint": bundle.Fingerprint,
			"certificate_node_id":     bundle.NodeID,
		}
	}
	merged, err := mergePluginConfigYAML(existing, incoming, name)
	if err != nil {
		return failed("invalid plugin config: " + err.Error())
	}
	if pluginConfigSemanticallyEqual(existing, merged) {
		resultMap := map[string]any{
			"configured": name, "config": configPath, "restart": false, "config_unchanged": true,
		}
		for k, v := range certMeta {
			resultMap[k] = v
		}
		result, _ := json.Marshal(resultMap)
		message := "plugin config unchanged"
		if payload.CertificateID != 0 {
			message = "plugin config unchanged; relay certificate reloaded in place"
		}
		return OpsReport{Status: "success", Message: message, Result: result}, false
	}
	tmp, err := os.CreateTemp(filepath.Dir(configPath), ".plugin-config-*")
	if err != nil {
		return failed("create temp plugin config: " + err.Error())
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(merged); err != nil {
		_ = tmp.Close()
		return failed("write temp plugin config: " + err.Error())
	}
	if err := tmp.Close(); err != nil {
		return failed("close temp plugin config: " + err.Error())
	}
	if err := os.Chmod(tmpPath, 0o644); err != nil {
		return failed("chmod temp plugin config: " + err.Error())
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		return failed("replace plugin config: " + err.Error())
	}
	if plugins == nil {
		return failed("plugin manager is not available for reload")
	}
	if err := plugins.Reload(name); err != nil {
		return failed("reload plugin: " + err.Error())
	}
	resultMap := map[string]any{
		"configured": name, "config": configPath, "restart": false, "reloaded": true,
	}
	for k, v := range certMeta {
		resultMap[k] = v
	}
	result, _ := json.Marshal(resultMap)
	return OpsReport{Status: "success", Message: "plugin config updated; plugin reloaded",
		Result: result}, false
}

// pluginConfigSemanticallyEqual 比较两份 YAML 配置解析后的语义是否一致
// （忽略注释、缩进与键顺序差异）。
func pluginConfigSemanticallyEqual(existing, merged []byte) bool {
	var a, b any
	if err := yaml.Unmarshal(existing, &a); err != nil {
		return false
	}
	if err := yaml.Unmarshal(merged, &b); err != nil {
		return false
	}
	return reflect.DeepEqual(a, b)
}

// mergePluginConfigYAML 把 incoming（YAML mapping）的顶层键合并进 existing
// （YAML mapping）：同名键覆盖、缺省键追加，existing 中其它键原样保留。
// name 键（若 incoming 里出现）必须与插件名一致，避免误写他插件清单。
func mergePluginConfigYAML(existing, incoming []byte, pluginName string) ([]byte, error) {
	var baseDoc, nextDoc yaml.Node
	if err := yaml.Unmarshal(existing, &baseDoc); err != nil {
		return nil, fmt.Errorf("parse existing config: %w", err)
	}
	if len(baseDoc.Content) == 0 || baseDoc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("existing config must be a YAML mapping")
	}
	if err := yaml.Unmarshal(incoming, &nextDoc); err != nil {
		return nil, fmt.Errorf("parse incoming config: %w", err)
	}
	if len(nextDoc.Content) == 0 || nextDoc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("incoming config must be a YAML mapping")
	}
	base := baseDoc.Content[0]
	next := nextDoc.Content[0]
	for i := 0; i+1 < len(next.Content); i += 2 {
		key := next.Content[i].Value
		value := next.Content[i+1]
		if key == "name" && value.Value != pluginName {
			return nil, fmt.Errorf("config name %q does not match plugin %q", value.Value, pluginName)
		}
		replaced := false
		for j := 0; j+1 < len(base.Content); j += 2 {
			if base.Content[j].Value == key {
				base.Content[j+1] = value
				replaced = true
				break
			}
		}
		if !replaced {
			base.Content = append(base.Content, next.Content[i], value)
		}
	}
	out, err := yaml.Marshal(&baseDoc)
	if err != nil {
		return nil, fmt.Errorf("encode merged config: %w", err)
	}
	return out, nil
}

// executePluginInstall 从控制面 artifact 下载插件可执行文件，写入插件配置目录，
// 由调用方在回报后重启 agent 让插件管理器重新加载。
func executePluginInstall(ctx context.Context, cfg config.ControlPlaneConfig, dataDir, name string,
	payload pluginActionPayload, client *Client, agentID uint64, log logx.Logger,
) (OpsReport, bool) {
	if strings.TrimSpace(cfg.PluginsConfDir) == "" {
		return failed("plugins_conf_dir is not configured")
	}
	if strings.TrimSpace(payload.Config) == "" {
		return failed("plugin install requires config (YAML)")
	}
	if payload.ArtifactID == 0 && strings.TrimSpace(payload.URL) == "" {
		return failed("plugin install requires artifact_id or url")
	}
	filename := strings.TrimSpace(payload.Filename)
	if filename == "" {
		filename = name + ".bin"
	}
	filename = filepath.Base(filename)
	if filename == "" || filename == "." || filename == ".." {
		return failed("invalid plugin filename")
	}
	workDir := filepath.Join(dataDir, "plugins")
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		return failed("create plugin workdir: " + err.Error())
	}
	tmp, err := os.CreateTemp(workDir, ".download-*")
	if err != nil {
		return failed("create download file: " + err.Error())
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)
	if err := downloadTaskArtifact(ctx, client, agentID, payload.ArtifactID, payload.URL, tmpPath); err != nil {
		return failed("download plugin artifact: " + err.Error())
	}
	if err := verifySHA256(tmpPath, payload.SHA256); err != nil {
		return failed(err.Error())
	}
	binDir := filepath.Join(workDir, "bin")
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		return failed("create plugin bin dir: " + err.Error())
	}
	target := filepath.Join(binDir, filename)
	if err := copyFile(tmpPath, target, 0o755); err != nil {
		return failed("install plugin binary: " + err.Error())
	}
	if err := os.Chmod(target, 0o755); err != nil {
		return failed("chmod plugin binary: " + err.Error())
	}
	configPath := filepath.Join(cfg.PluginsConfDir, name+".yaml")
	if err := writeInstalledPluginConfig(configPath, name, target, payload.Config, payload.Enable); err != nil {
		return failed("write plugin config: " + err.Error())
	}
	log.Info("plugin installed", "plugin", name, "binary", target)
	result, _ := json.Marshal(map[string]any{
		"installed": name, "binary": target, "config": configPath, "restart": true,
	})
	return OpsReport{Status: "success", Message: "plugin installed; restarting agent",
		Result: result}, true
}

// writeInstalledPluginConfig 用 YAML 节点方式写入/覆盖 name、exec_path、enable（以及缺失的 cron）。
func writeInstalledPluginConfig(path, name, execPath, raw string, enable bool) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("plugin config must be a YAML mapping")
	}
	mapping := doc.Content[0]
	setYAML := func(key, value string, tag string) {
		node := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
		for index := 0; index+1 < len(mapping.Content); index += 2 {
			if mapping.Content[index].Value == key {
				mapping.Content[index+1] = node
				return
			}
		}
		mapping.Content = append(mapping.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, node)
	}
	setYAML("name", name, "!!str")
	setYAML("exec_path", execPath, "!!str")
	if enable {
		setYAML("enable", "true", "!!bool")
	} else {
		setYAML("enable", "false", "!!bool")
	}
	hasCron := false
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == "cron" {
			hasCron = true
			break
		}
	}
	if !hasCron {
		setYAML("cron", "0 */5 * * * *", "!!str")
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o644)
}

// executePluginUninstall 删除插件 YAML 与受管二进制。
func executePluginUninstall(cfg config.ControlPlaneConfig, dataDir, name string) (OpsReport, bool) {
	if strings.TrimSpace(cfg.PluginsConfDir) == "" {
		return failed("plugins_conf_dir is not configured")
	}
	configPath := filepath.Join(cfg.PluginsConfDir, name+".yaml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		return failed("plugin config not found: " + err.Error())
	}
	var meta struct {
		ExecPath string `yaml:"exec_path"`
	}
	_ = yaml.Unmarshal(data, &meta)
	if err := os.Remove(configPath); err != nil {
		return failed("remove plugin config: " + err.Error())
	}
	binRoot := filepath.Join(dataDir, "plugins", "bin")
	if meta.ExecPath != "" {
		absolute, err := filepath.Abs(meta.ExecPath)
		if err == nil && strings.HasPrefix(absolute, binRoot) {
			_ = os.Remove(absolute)
		}
	}
	result, _ := json.Marshal(map[string]any{"uninstalled": name, "restart": true})
	return OpsReport{Status: "success", Message: "plugin uninstalled; restarting agent",
		Result: result}, true
}

func executeConfigPush(ctx context.Context, cfg config.ControlPlaneConfig,
	task OpsTask, pol *policy.Engine,
) (OpsReport, bool) {
	var payload configPushPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid config_push payload: " + err.Error())
	}
	if len(payload.Files) == 0 && len(payload.Commands) == 0 {
		return failed("config_push requires files or commands")
	}
	// 先完整过一遍本地策略再动磁盘：部分写入后拒绝会留下半套配置。
	for _, file := range payload.Files {
		target, err := resolveOpsPath(cfg.OpsApplyRoot, file.Path)
		if err != nil {
			return failed(err.Error())
		}
		if d := pol.CheckPathWrite(target); !d.Allowed {
			return deniedOps(d), false
		}
	}
	for _, command := range payload.Commands {
		if !allowedConfigCommand(command) {
			return failed("command is not allowed: " + command)
		}
		if d := pol.CheckCommand(command); !d.Allowed {
			return deniedOps(d), false
		}
	}
	for _, file := range payload.Files {
		target, err := resolveOpsPath(cfg.OpsApplyRoot, file.Path)
		if err != nil {
			return failed(err.Error())
		}
		mode := os.FileMode(0o644)
		if strings.TrimSpace(file.Mode) != "" {
			if parsed, err := parseFileMode(file.Mode); err == nil {
				mode = parsed
			}
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return failed("create dir: " + err.Error())
		}
		if err := os.WriteFile(target, []byte(file.Content), mode); err != nil {
			return failed("write file: " + err.Error())
		}
	}
	outputs := make([]string, 0, len(payload.Commands))
	for _, command := range payload.Commands {
		execution := ExecuteCommand(ctx, os.TempDir(), command, 2*time.Minute, 256<<10)
		outputs = append(outputs, fmt.Sprintf("%s => exit=%d %s", command, execution.ExitCode,
			strings.TrimSpace(execution.Output)))
		if execution.ExitCode != 0 {
			result, _ := json.Marshal(map[string]any{"commands": outputs})
			return OpsReport{Status: "failed", Message: "refresh command failed", Result: result}, false
		}
	}
	result, _ := json.Marshal(map[string]any{"files": len(payload.Files), "commands": outputs})
	return OpsReport{Status: "success", Message: "config applied", Result: result}, false
}

func executeConfigFetch(ctx context.Context, cfg config.ControlPlaneConfig,
	task OpsTask, pol *policy.Engine,
) (OpsReport, bool) {
	var payload configFetchPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid config_fetch payload: " + err.Error())
	}
	if len(payload.Paths) == 0 {
		return failed("config_fetch requires paths")
	}
	type fileResult struct {
		Path    string `json:"path"`
		Content string `json:"content,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	results := make([]fileResult, 0, len(payload.Paths))
	for _, path := range payload.Paths {
		target, err := resolveOpsPath(cfg.OpsApplyRoot, path)
		if err == nil {
			if d := pol.CheckPathRead(target); !d.Allowed {
				return deniedOps(d), false
			}
		}
		if err != nil {
			results = append(results, fileResult{Path: path, Error: err.Error()})
			continue
		}
		data, err := os.ReadFile(target)
		if err != nil {
			results = append(results, fileResult{Path: path, Error: err.Error()})
			continue
		}
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		results = append(results, fileResult{Path: path, Content: string(data)})
	}
	result, _ := json.Marshal(map[string]any{"files": results})
	return OpsReport{Status: "success", Message: "config fetched", Result: result}, false
}

// executeUpgrade 是 HTTP 运维通道的升级链路（issue #4 之后）：
// 签名校验（配置了公钥即强制）→ sha256 强制核对 → 幂等检查 → 备份
// 回滚点 → 原子替换 → 失败自动恢复 → 落 pending 与审计事件。
// 与任务通道（internal/upgrade）共用同一套签名原文与 pending 契约。
func executeUpgrade(ctx context.Context, cfg config.ControlPlaneConfig, dataDir string,
	task OpsTask, client *Client, agentID uint64, log logx.Logger,
) (OpsReport, bool) {
	if !cfg.AllowUpgrade {
		return failed("upgrade is disabled by control_plane.allow_upgrade")
	}
	var payload upgradePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid upgrade payload: " + err.Error())
	}
	current, err := os.Executable()
	if err != nil {
		return failed("locate current executable: " + err.Error())
	}
	return runUpgradeChain(ctx, cfg, dataDir, current, task, payload, client, agentID, log)
}

// runUpgradeChain 是 executeUpgrade 的可测内核：current 由调用方注入
// （测试指向临时文件，生产为 os.Executable()）。
func runUpgradeChain(ctx context.Context, cfg config.ControlPlaneConfig, current, dataDir string,
	task OpsTask, payload upgradePayload, client *Client, agentID uint64, log logx.Logger,
) (OpsReport, bool) {
	if strings.TrimSpace(payload.SHA256) == "" {
		// 与 selfupdate 同一纪律：sha256 为空意味着「不校验」，而校验可
		// 绕过的升级通道没有存在价值——空摘要直接拒绝。
		return failed("upgrade payload requires sha256")
	}
	// --- 签名校验：公钥集合可用即强制，缺材料/不受信任/不匹配一律拒绝 ---
	keyring, krErr := loadUpgradeKeyring(cfg)
	if krErr != nil {
		return failed("load upgrade signing keys: " + krErr.Error())
	}
	strict := cfg.UpgradeRequireSignature || keyring != nil
	if strict && (strings.TrimSpace(payload.Signature) == "" || strings.TrimSpace(payload.KeyID) == "") {
		return failed("upgrade task must carry signature/key_id (enforced by node keyring)")
	}
	if payload.Signature != "" || payload.KeyID != "" {
		signed := upgrade.CanonicalUpgradePayload{
			ArtifactID:    strconv.FormatUint(payload.ArtifactID, 10),
			TargetVersion: payload.Version,
			SHA256:        strings.ToLower(strings.TrimSpace(payload.SHA256)),
		}
		if err := upgrade.VerifyUpgradeSignature(signed, payload.Signature, payload.KeyID, keyring); err != nil {
			log.Warn("upgrade signature rejected", "target_id", task.TargetID,
				"key_id", payload.KeyID, logx.ErrKey, err)
			return failed("upgrade signature rejected: " + err.Error())
		}
	}
	// --- 幂等：同一版本重复下发是 no-op ---
	if err := selfupdate.VerifySHA256File(current, payload.SHA256); err == nil {
		result, _ := json.Marshal(map[string]any{"version": payload.Version, "already_latest": true})
		return OpsReport{Status: "success", Message: "already at target version", Result: result}, false
	}
	artifactDir := artifactDirectory(cfg, dataDir)
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return failed("create artifact dir: " + err.Error())
	}
	tmp := filepath.Join(artifactDir, fmt.Sprintf("upgrade-%d.bin", task.TargetID))
	if err := downloadTaskArtifact(ctx, client, agentID, payload.ArtifactID, payload.URL, tmp); err != nil {
		return failed("download upgrade artifact: " + err.Error())
	}
	defer os.Remove(tmp)
	if err := selfupdate.VerifySHA256File(tmp, payload.SHA256); err != nil {
		return failed("verify upgrade artifact: " + err.Error())
	}
	// --- 备份回滚点：没有回滚点的升级不允许进行 ---
	stateDir := filepath.Join(dataDir, "upgrade")
	next := current + ".new"
	rollbackPath := current + upgrade.RollbackSuffix
	swapper := &selfupdate.Swapper{ExecPath: current, PrevPath: rollbackPath}
	if err := swapper.Backup(); err != nil {
		return failed("backup rollback point: " + err.Error())
	}
	rollbackMD5, _ := upgrade.FileMD5(rollbackPath)
	if err := copyFile(tmp, next, 0o755); err != nil {
		return failed("stage new binary: " + err.Error())
	}
	// 阶段文件复核一次 sha256，排除拷贝环节的位翻转。
	if err := selfupdate.VerifySHA256File(next, payload.SHA256); err != nil {
		_ = os.Remove(next)
		return failed("verify staged binary: " + err.Error())
	}
	if err := swapper.Replace(next); err != nil {
		_ = os.Remove(next)
		return failed("replace binary: " + err.Error())
	}
	// 替换后复核；不符则当场回滚，节点不停留在中间状态。
	if err := selfupdate.VerifySHA256File(current, payload.SHA256); err != nil {
		detail := "post-replace verification failed: " + err.Error()
		if rbErr := swapper.Rollback(); rbErr != nil {
			detail += "; rollback failed: " + rbErr.Error()
			log.Error("upgrade rollback failed", "target_id", task.TargetID, logx.ErrKey, rbErr)
		} else {
			detail += "; rolled back to previous version"
		}
		appendUpgradeJournal(log, stateDir, selfupdate.EventRolledBack, payload, detail)
		return failed(detail)
	}
	// --- 落 pending + 审计：进程重启后由 runOpsLoop 启动对账确认 ---
	if err := upgrade.SavePending(stateDir, &upgrade.PendingUpgrade{
		TaskID:       strconv.FormatUint(task.TargetID, 10),
		ArtifactID:   strconv.FormatUint(payload.ArtifactID, 10),
		ToVersion:    payload.Version,
		SHA256:       strings.ToLower(strings.TrimSpace(payload.SHA256)),
		RollbackPath: rollbackPath,
		RollbackMD5:  rollbackMD5,
		ReplacedAt:   time.Now().Unix(),
		State:        upgrade.PendingStatePending,
	}); err != nil {
		log.Warn("save upgrade pending failed", logx.ErrKey, err)
	}
	appendUpgradeJournal(log, stateDir, selfupdate.EventReplaced, payload,
		fmt.Sprintf("rollback point %s (md5 %s)", rollbackPath, rollbackMD5))
	log.Info("agent upgraded", "version", payload.Version, "rollback_point", rollbackPath)
	result, _ := json.Marshal(map[string]any{
		"version": payload.Version, "restart": true, "rollback_point": rollbackPath,
	})
	return OpsReport{Status: "success", Message: "upgraded", Result: result}, true
}

// loadUpgradeKeyring 按 HTTP 通道配置构造公钥集合；未配置时返回 nil
// （不强制签名校验，除非 upgrade_require_signature）。
func loadUpgradeKeyring(cfg config.ControlPlaneConfig) (*selfupdate.Keyring, error) {
	path := strings.TrimSpace(cfg.UpgradeKeysFile)
	if path == "" {
		return nil, nil
	}
	store := &selfupdate.KeyringStore{Path: path, RevokedPath: strings.TrimSpace(cfg.UpgradeRevokedKeysFile)}
	return store.Get()
}

// appendUpgradeJournal 追加一条 HTTP 通道升级审计事件；失败只记日志
// （审计尽力而为，不能阻塞升级主链路）。
func appendUpgradeJournal(log logx.Logger, stateDir, event string, payload upgradePayload, detail string) {
	j := &selfupdate.Journal{Path: filepath.Join(stateDir, upgrade.JournalFilename)}
	if err := j.Append(selfupdate.Event{
		Event:     event,
		ToVersion: payload.Version,
		SHA256:    strings.ToLower(strings.TrimSpace(payload.SHA256)),
		KeyID:     payload.KeyID,
		Detail:    detail,
	}); err != nil && log != nil {
		log.Warn("append upgrade journal failed", "event", event, logx.ErrKey, err)
	}
}

// isGzipTarFile 判断文件头是否为 gzip 魔数（0x1f 0x8b）：
// 制品文件名不可靠时按内容识别 tar.gz 形态。
func isGzipTarFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return magic[0] == 0x1f && magic[1] == 0x8b
}

func executeRunArtifact(ctx context.Context, cfg config.ControlPlaneConfig, dataDir string,
	task OpsTask, client *Client, agentID uint64, log logx.Logger, pol *policy.Engine,
) (OpsReport, bool) {
	var payload runArtifactPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid run_artifact payload: " + err.Error())
	}
	filename := filepath.Base(strings.TrimSpace(payload.Filename))
	if filename == "" || filename == "." {
		filename = fmt.Sprintf("artifact-%d.bin", task.TargetID)
	}
	workDir := filepath.Join(artifactDirectory(cfg, dataDir), fmt.Sprintf("task-%d", task.TargetID))
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return failed("create work dir: " + err.Error())
	}
	// 工作目录回收（#117）：缺省（ops.keep_artifact_workdir=false）在返回前
	// RemoveAll——成功与失败（含下载中途失败、校验失败、策略拒绝）一律清理，
	// 半成品文件同样清掉；置 true 时目录保留，交给 WorkDirCleaner 按 TTL
	// 回收（排障用）。
	if !cfg.KeepArtifactWorkdir {
		defer func() {
			if err := os.RemoveAll(workDir); err != nil {
				log.Warn("run_artifact workdir cleanup failed", "dir", workDir, logx.ErrKey, err)
			}
		}()
	}
	target := filepath.Join(workDir, filename)
	if err := downloadTaskArtifact(ctx, client, agentID, payload.ArtifactID, payload.URL, target); err != nil {
		return failed("download artifact: " + err.Error())
	}
	if err := verifySHA256(target, payload.SHA256); err != nil {
		return failed(err.Error())
	}
	if err := os.Chmod(target, 0o755); err != nil {
		return failed("chmod artifact: " + err.Error())
	}
	timeout := time.Duration(payload.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	if d := pol.CheckTimeout(timeout); !d.Allowed {
		return deniedOps(d), false
	}
	args := payload.Args
	command := target
	// tar_gz 形态制品（diaglite manage 后端默认形态）：解包后执行根目录
	// run.sh，与 legacy TCP 通道 agent 的 `sh run.sh $1` 语义一致——同一
	// wrapper 形态在两类通道上通用，混合机型不需要按 agent 通道选 wrapper。
	if isGzipTarFile(target) || strings.HasSuffix(filename, ".tar.gz") || strings.HasSuffix(filename, ".tgz") {
		if err := taskrunner.UnpackTarGz(target, workDir); err != nil {
			return failed("extract tar_gz artifact: " + err.Error())
		}
		runScript := filepath.Join(workDir, "run.sh")
		if _, err := os.Stat(runScript); err != nil {
			return failed("tar_gz artifact has no run.sh at its root")
		}
		command = "sh"
		args = append([]string{runScript}, payload.Args...)
	} else if strings.TrimSpace(payload.Interpreter) != "" {
		interpreter := strings.TrimSpace(payload.Interpreter)
		switch interpreter {
		case "bash", "sh", "python3", "perl":
		default:
			return failed("interpreter is not allowed: " + interpreter)
		}
		command = interpreter
		args = append([]string{target}, payload.Args...)
	}
	// 本地策略裁决真实启动的命令行（如 interpreter + 脚本路径 + 参数），
	// 黑名单能覆盖 "sudo ..." / "curl ... | sh" 这类启动形态。
	if d := pol.CheckCommand(strings.Join(append([]string{command}, args...), " ")); !d.Allowed {
		return deniedOps(d), false
	}
	execResult := executeProgram(ctx, workDir, command, args, payload.Env, timeout, 256<<10)
	result, _ := json.Marshal(execResult)
	status := "success"
	message := "artifact executed"
	if execResult.ExitCode != 0 {
		status = "failed"
		message = fmt.Sprintf("artifact exited with code %d", execResult.ExitCode)
	}
	log.Info("run_artifact finished", "status", status,
		"exit_code", execResult.ExitCode)
	return OpsReport{Status: status, Message: message, Result: result}, false
}

func executeFilePull(ctx context.Context, _ string, task OpsTask, client *Client, agentID uint64,
	log logx.Logger, pol *policy.Engine,
) (OpsReport, bool) {
	var payload struct {
		LocalPath string `json:"local_path"`
		MaxSize   int64  `json:"max_size"`
		Source    string `json:"source"`
	}
	if err := json.Unmarshal(task.Payload, &payload); err != nil || strings.TrimSpace(payload.LocalPath) == "" {
		return failed("invalid file_pull payload (local_path required)")
	}
	if d := pol.CheckPathRead(payload.LocalPath); !d.Allowed {
		return deniedOps(d), false
	}
	file, err := os.Open(payload.LocalPath)
	if err != nil {
		return failed("open local file: " + err.Error())
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return failed("local path is not a regular file")
	}
	if payload.MaxSize > 0 && info.Size() > payload.MaxSize {
		return failed("local file exceeds max_size")
	}
	name := payload.Source
	if name == "" {
		name = filepath.Base(payload.LocalPath)
	}
	artifact, err := client.UploadArtifact(ctx, agentID, name, filepath.Base(payload.LocalPath), file, info.Size())
	if err != nil {
		return failed("upload artifact: " + err.Error())
	}
	result, _ := json.Marshal(map[string]any{"status": "ok", "artifact_id": artifact.ID,
		"md5": artifact.MD5, "size": artifact.Size})
	log.Info("file_pull uploaded", "path", payload.LocalPath, "artifact_id", artifact.ID)
	return OpsReport{Status: "success", Message: "file uploaded", Result: result}, false
}

func executePackageInstall(ctx context.Context, cfg config.ControlPlaneConfig,
	task OpsTask, pol *policy.Engine,
) (OpsReport, bool) {
	if !cfg.AllowPackageInstall {
		return failed("package_install is disabled by control_plane.allow_package_install")
	}
	var payload packageInstallPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid package_install payload: " + err.Error())
	}
	if len(payload.Packages) == 0 {
		return failed("packages is required")
	}
	for _, name := range payload.Packages {
		if !packageNamePattern.MatchString(name) {
			return failed("invalid package name: " + name)
		}
	}
	action := strings.TrimSpace(payload.Action)
	if action == "" {
		action = "install"
	}
	var command string
	switch {
	case pathExists("/usr/bin/apt-get") || pathExists("/bin/apt-get"):
		verb := "install"
		if action == "remove" {
			verb = "remove"
		}
		command = "apt-get " + verb + " -y -- " + strings.Join(payload.Packages, " ")
		command = "DEBIAN_FRONTEND=noninteractive " + command
	case pathExists("/usr/bin/dnf") || pathExists("/bin/dnf"):
		verb := "install"
		if action == "remove" {
			verb = "remove"
		}
		command = "dnf " + verb + " -y -- " + strings.Join(payload.Packages, " ")
	case pathExists("/usr/bin/yum") || pathExists("/bin/yum"):
		verb := "install"
		if action == "remove" {
			verb = "remove"
		}
		command = "yum " + verb + " -y -- " + strings.Join(payload.Packages, " ")
	default:
		return failed("no supported package manager (apt-get/dnf/yum)")
	}
	if d := pol.CheckCommand(command); !d.Allowed {
		return deniedOps(d), false
	}
	execution := ExecuteCommand(ctx, os.TempDir(), command, 10*time.Minute, 256<<10)
	result, _ := json.Marshal(map[string]any{
		"command": command, "exit_code": execution.ExitCode, "output": execution.Output,
		"truncated": strings.Contains(execution.Output, "[output truncated]"),
	})
	status := "success"
	message := "package operation finished"
	if execution.ExitCode != 0 {
		status = "failed"
		message = fmt.Sprintf("package manager exited with code %d", execution.ExitCode)
	}
	return OpsReport{Status: status, Message: message, Result: result}, false
}

type programResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

func executeProgram(ctx context.Context, workDir, name string, args []string, env map[string]string,
	timeout time.Duration, maxOutput int64,
) programResult {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Dir = workDir
	cmd.Env = os.Environ()
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	stdout := &limitedBuffer{limit: maxOutput}
	stderr := &limitedBuffer{limit: maxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	setProcessGroup(cmd)
	err := cmd.Start()
	if err != nil {
		return programResult{ExitCode: -1, Stderr: err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-runCtx.Done():
		killProcessGroup(cmd, done)
		return programResult{ExitCode: 124, Stdout: stdout.String(), Stderr: "timeout", Truncated: true}
	case err := <-done:
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		return programResult{ExitCode: code, Stdout: stdout.String(), Stderr: stderr.String(),
			Truncated: stdout.truncated || stderr.truncated}
	}
}

const (
	// rawArtifactMaxBytes bounds control-plane directed task artifacts. The
	// largest expected item is an agent upgrade binary, far below this cap.
	rawArtifactMaxBytes int64 = 512 << 20
	// rawArtifactDownloadTimeout is the total wall-clock limit for one raw URL
	// download. Caller task contexts normally impose a stricter deadline.
	rawArtifactDownloadTimeout = 15 * time.Minute
)

var errArtifactTooLarge = errors.New("artifact exceeds maximum download size")

// rawArtifactHTTPClient reuses one guarded transport across raw URL
// downloads. Metadata addresses are rejected at URL validation, redirect
// validation, and dial time so DNS changes cannot bypass the host check.
var rawArtifactHTTPClient = newRawArtifactHTTPClient()

func newRawArtifactHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	dialer.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("validate artifact dial target: %w", err)
		}
		if zone := strings.IndexByte(host, '%'); zone >= 0 {
			host = host[:zone]
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("artifact download refused unresolved dial address %q", address)
		}
		if forbiddenMetadataIP(ip) {
			return fmt.Errorf("artifact download refused metadata address %s", ip)
		}
		return nil
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   rawArtifactDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("artifact download stopped after 10 redirects")
			}
			_, err := validateRawArtifactURL(req.URL.String())
			return err
		},
	}
}

func downloadTaskArtifact(ctx context.Context, client *Client, agentID, artifactID uint64,
	rawURL, target string,
) error {
	return downloadTaskArtifactWithLimit(ctx, client, agentID, artifactID, rawURL, target, rawArtifactMaxBytes)
}

func downloadTaskArtifactWithLimit(ctx context.Context, client *Client, agentID, artifactID uint64,
	rawURL, target string, maxBytes int64,
) error {
	if maxBytes <= 0 {
		return fmt.Errorf("invalid artifact size limit: %d", maxBytes)
	}

	var rawReq *http.Request
	if artifactID > 0 {
		if client == nil {
			return errors.New("artifact download requires a control-plane client")
		}
	} else {
		validatedURL, err := validateRawArtifactURL(rawURL)
		if err != nil {
			return err
		}
		rawReq, err = http.NewRequestWithContext(ctx, http.MethodGet, validatedURL.String(), nil)
		if err != nil {
			return fmt.Errorf("build artifact request: %w", err)
		}
	}

	file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = file.Close()
			_ = os.Remove(target)
		}
	}()

	writer := &artifactLimitWriter{writer: file, remaining: maxBytes, limit: maxBytes}
	if artifactID > 0 {
		err = client.DownloadArtifact(ctx, agentID, artifactID, writer)
	} else {
		var resp *http.Response
		resp, err = rawArtifactHTTPClient.Do(rawReq)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				err = fmt.Errorf("download: HTTP %d", resp.StatusCode)
			} else if resp.ContentLength > maxBytes {
				err = fmt.Errorf("%w of %d bytes (content-length %d)", errArtifactTooLarge, maxBytes, resp.ContentLength)
			} else {
				_, err = io.Copy(writer, resp.Body)
			}
		}
	}
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close artifact file: %w", err)
	}
	succeeded = true
	return nil
}

type artifactLimitWriter struct {
	writer    io.Writer
	remaining int64
	limit     int64
}

func (w *artifactLimitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, fmt.Errorf("%w of %d bytes", errArtifactTooLarge, w.limit)
	}
	n, err := w.writer.Write(p)
	w.remaining -= int64(n)
	return n, err
}

func validateRawArtifactURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("artifact_id or url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid artifact URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("artifact URL scheme must be http or https, got %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, errors.New("artifact URL host is required")
	}
	if u.User != nil {
		return nil, errors.New("artifact URL must not contain userinfo")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if forbiddenMetadataHostname(host) {
		return nil, fmt.Errorf("artifact URL refused metadata host %q", u.Hostname())
	}
	ipHost := host
	if zone := strings.IndexByte(ipHost, '%'); zone >= 0 {
		ipHost = ipHost[:zone]
	}
	if ip := net.ParseIP(ipHost); ip != nil && forbiddenMetadataIP(ip) {
		return nil, fmt.Errorf("artifact URL refused metadata address %s", ip)
	}
	return u, nil
}

func forbiddenMetadataHostname(host string) bool {
	switch host {
	case "metadata.google.internal", "metadata.goog", "instance-data.ec2.internal":
		return true
	default:
		return false
	}
}

func forbiddenMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Alibaba Cloud and Azure host metadata services on these addresses;
		// link-local 169.254.0.0/16 is covered above.
		return v4.Equal(net.IPv4(100, 100, 100, 200)) || v4.Equal(net.IPv4(168, 63, 129, 16))
	}
	// AWS IMDS over IPv6.
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

func verifySHA256(path, expected string) error {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "" {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if actual != expected {
		return fmt.Errorf("sha256 mismatch: got %s want %s", actual, expected)
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func resolveOpsPath(root, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !filepath.IsAbs(raw) {
		return "", fmt.Errorf("path must be absolute: %q", raw)
	}
	for _, segment := range strings.Split(filepath.ToSlash(raw), "/") {
		if segment == ".." {
			return "", fmt.Errorf("path traversal is not allowed: %q", raw)
		}
	}
	root = strings.TrimSpace(root)
	if root == "" {
		root = "/"
	}
	target := filepath.Join(root, filepath.Clean("/"+raw))
	return target, nil
}

func allowedConfigCommand(command string) bool {
	command = strings.TrimSpace(command)
	allowedPrefixes := []string{
		"systemctl daemon-reload",
		"systemctl reload ",
		"systemctl restart ",
		"dnf makecache",
		"yum makecache",
		"apt-get update",
		"update-ca-trust",
		"update-ca-certificates",
	}
	for _, prefix := range allowedPrefixes {
		if strings.HasPrefix(command, prefix) {
			return true
		}
	}
	return false
}

func parseFileMode(raw string) (os.FileMode, error) {
	value, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(raw), "0o"), 8, 32)
	if err != nil {
		return 0, err
	}
	return os.FileMode(value), nil
}

func artifactDirectory(cfg config.ControlPlaneConfig, dataDir string) string {
	if strings.TrimSpace(cfg.ArtifactDir) != "" {
		return cfg.ArtifactDir
	}
	return filepath.Join(dataDir, "artifacts")
}

func failed(message string) (OpsReport, bool) {
	return OpsReport{Status: "failed", Message: message}, false
}

func pathExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(cmd *exec.Cmd, done <-chan error) {
	signalGroup(cmd, syscall.SIGTERM)
	select {
	case <-done:
		return
	case <-time.After(5 * time.Second):
		signalGroup(cmd, syscall.SIGKILL)
		<-done
	}
}

// patchPackageSpec contains a pinned release and the reviewed precondition.
type patchPackageSpec struct {
	Expected string `json:"expected"`
	Name     string `json:"name"`
	Version  string `json:"version"`
}

type patchApplyPayload struct {
	Packages   []patchPackageSpec `json:"packages"`
	TimeoutSec int                `json:"timeout_sec"`
}

const bootArg = "kernel.random.boot_id"

var bootIDPattern = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)

func bootID() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	id := strings.TrimSpace(string(raw))
	if err != nil || !bootIDPattern.MatchString(id) {
		return ""
	}
	return id
}

func disabledWorkflow(detail string) (OpsReport, bool) {
	return deniedOps(policy.Decision{Reason: "action_disabled", Detail: detail}), false
}

var patchNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
var patchVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+~-]{0,127}$`)

// executePatchApply 精确版本安装补丁包：独立于 package_install 的开关与语义，
// 返回安装前后版本作为证据。默认关闭，且需通过节点本地策略 CheckCommand。
func executePatchApply(ctx context.Context, cfg config.ControlPlaneConfig, task OpsTask, pol *policy.Engine) (OpsReport, bool) {
	if !cfg.AllowPatchApply {
		return disabledWorkflow("patch_apply is disabled by control_plane.allow_patch_apply")
	}
	var payload patchApplyPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid patch_apply payload: " + err.Error())
	}
	if !cfg.EnableInventory || hostRootEnv() != "" {
		return disabledWorkflow("patch_apply requires a native agent with inventory enabled")
	}
	for _, p := range payload.Packages {
		if !patchVersionPattern.MatchString(p.Expected) {
			return failed("missing or invalid reviewed version")
		}
	}
	pm := detectPackageManager()
	if pm == "" {
		return failed("no supported package manager (apt-get/dnf/yum)")
	}
	command, cerr := buildPatchInstallCommand(pm, payload.Packages)
	if cerr != nil {
		return failed(cerr.Error())
	}
	if d := pol.CheckCommand(command); !d.Allowed {
		return deniedOps(d), false
	}
	before := queryInstalledVersions(ctx, pm, payload.Packages)
	for _, p := range payload.Packages {
		if before[p.Name] != p.Expected {
			return failed("installed version differs from the approved inventory for " + p.Name)
		}
	}
	timeout := 10 * time.Minute
	if payload.TimeoutSec > 0 && payload.TimeoutSec <= 3600 {
		timeout = time.Duration(payload.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	execution := ExecuteCommand(runCtx, os.TempDir(), command, timeout, 256<<10)
	after := queryInstalledVersions(ctx, pm, payload.Packages)
	result, _ := json.Marshal(map[string]any{
		"command": command, "exit_code": execution.ExitCode, "output": execution.Output,
		"truncated": strings.Contains(execution.Output, "[output truncated]"),
		"before":    before, "after": after, "reboot_required": pathExists("/var/run/reboot-required"),
	})
	status := "success"
	message := "patch apply finished"
	for _, p := range payload.Packages {
		if after[p.Name] != p.Version {
			status = "failed"
			message = "installed version differs from the pinned release for " + p.Name
			break
		}
	}
	if execution.ExitCode != 0 {
		status = "failed"
		message = fmt.Sprintf("package manager exited with code %d", execution.ExitCode)
	}
	return OpsReport{Status: status, Message: message, Result: result}, false
}

// queryInstalledVersions 查询当前已安装版本（rpm / dpkg），失败项留空不伪造。
func queryInstalledVersions(ctx context.Context, pm string, pkgs []patchPackageSpec) map[string]string {
	out := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		if ctx.Err() != nil || !patchNamePattern.MatchString(p.Name) {
			break
		}
		q, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(q, "rpm", "-q", "--qf", "%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n", "--", p.Name)
		if pm == "apt" {
			cmd = exec.CommandContext(q, "dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}\n", "--", p.Name)
		}
		b, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		version := strings.TrimSpace(string(b))
		if pm == "apt" {
			status, v, ok := strings.Cut(version, "|")
			if !ok || !strings.HasPrefix(status, "ii") {
				continue
			}
			version = v
		} else {
			version = strings.TrimPrefix(version, "0:")
		}
		if patchVersionPattern.MatchString(version) {
			out[p.Name] = version
		}
	}
	return out
}

// A scheduled shutdown is not a reboot confirmation. The next inventory must
// carry a different kernel boot identifier.
type rebootPayload struct {
	DelaySec int `json:"delay_sec"`
}

// executeReboot 计划重启节点。默认关闭（allow_reboot），需过节点本地策略
// CheckCommand；使用 shutdown -r 延迟执行，保证回执先送达控制面。
func executeReboot(ctx context.Context, cfg config.ControlPlaneConfig, task OpsTask, pol *policy.Engine) (OpsReport, bool) {
	if !cfg.AllowReboot {
		return disabledWorkflow("reboot is disabled by control_plane.allow_reboot")
	}
	var payload rebootPayload
	if len(task.Payload) > 0 && string(task.Payload) != "" {
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return failed("invalid reboot payload: " + err.Error())
		}
	}
	if payload.DelaySec < 60 || payload.DelaySec > 3600 {
		return failed("delay_sec must be between 60 and 3600")
	}
	id := bootID()
	if id == "" || !cfg.EnableInventory || hostRootEnv() != "" {
		return disabledWorkflow("reboot requires a native agent with boot identity and inventory")
	}
	command := fmt.Sprintf("shutdown -r +%d", (payload.DelaySec+59)/60)
	if d := pol.CheckCommand(command); !d.Allowed {
		return deniedOps(d), false
	}
	execution := ExecuteCommand(ctx, os.TempDir(), command, 15*time.Second, 4096)
	result, _ := json.Marshal(map[string]any{
		"command": command, "exit_code": execution.ExitCode, "output": execution.Output,
		"delay_sec": payload.DelaySec, "boot_id": id,
	})
	if execution.ExitCode != 0 {
		return OpsReport{Status: "failed", Message: fmt.Sprintf("reboot schedule exited with code %d", execution.ExitCode), Result: result}, false
	}
	return OpsReport{Status: "success", Message: "reboot scheduled", Result: result}, false
}

// detectPackageManager 返回节点可用的包管理器：apt / dnf / yum，空 = 不支持。
func detectPackageManager() string {
	switch {
	case pathExists("/usr/bin/apt-get") || pathExists("/bin/apt-get"):
		return "apt"
	case pathExists("/usr/bin/dnf") || pathExists("/bin/dnf"):
		return "dnf"
	case pathExists("/usr/bin/yum") || pathExists("/bin/yum"):
		return "yum"
	}
	return ""
}

// buildPatchInstallCommand 根据包管理器与补丁清单构造安装命令（纯函数，便于单测）。
// Never fall back to the unversioned package name.
func buildPatchInstallCommand(pm string, pkgs []patchPackageSpec) (string, error) {
	if len(pkgs) == 0 || len(pkgs) > 200 {
		return "", errors.New("expected 1-200 pinned packages")
	}
	seen := map[string]bool{}
	specs := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		if !patchNamePattern.MatchString(p.Name) || !patchVersionPattern.MatchString(p.Version) || seen[p.Name] {
			return "", errors.New("invalid or duplicate pinned package")
		}
		seen[p.Name] = true
		switch pm {
		case "apt":
			specs = append(specs, p.Name+"="+p.Version)
		case "dnf", "yum":
			_, rel, ok := strings.Cut(p.Version, "-")
			if !ok || rel == "" {
				return "", errors.New("rpm release is required")
			}
			specs = append(specs, p.Name+"-"+p.Version)
		default:
			return "", fmt.Errorf("unsupported package manager %q", pm)
		}
	}
	if pm == "apt" {
		return "DEBIAN_FRONTEND=noninteractive apt-get install -y -- " + strings.Join(specs, " "), nil
	}
	return pm + " install -y -- " + strings.Join(specs, " "), nil
}

// fileDistributePayload 文件分发入参：下载 artifact 并落盘到 target_path。
type fileDistributePayload struct {
	ArtifactID uint64 `json:"artifact_id"`
	URL        string `json:"url"`
	SHA256     string `json:"sha256"`
	Filename   string `json:"filename"`
	TargetPath string `json:"target_path"`
	Mode       string `json:"mode"`
	TimeoutSec int    `json:"timeout_sec"`
}

// executeFileDistribute 下载制品、校验 sha256、原子落盘到目标路径。
// 默认关闭（allow_file_distribute），目标路径需过本地策略 CheckPathWrite。
func executeFileDistribute(ctx context.Context, cfg config.ControlPlaneConfig, dataDir string, task OpsTask,
	client *Client, agentID uint64, log logx.Logger, pol *policy.Engine,
) (OpsReport, bool) {
	if !cfg.AllowFileDistribute {
		return disabledWorkflow("file_distribute is disabled by control_plane.allow_file_distribute")
	}
	var payload fileDistributePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return failed("invalid file_distribute payload: " + err.Error())
	}
	target := strings.TrimSpace(payload.TargetPath)
	root, rel, ok := distributionPath(cfg.DistributionRoots, target)
	if !ok {
		return disabledWorkflow("target_path must be below a configured distribution root")
	}
	if digest, err := hex.DecodeString(payload.SHA256); err != nil || len(digest) != sha256.Size || payload.ArtifactID == 0 || payload.URL != "" {
		return failed("managed artifact and SHA-256 are required")
	}
	mode := os.FileMode(0644)
	switch payload.Mode {
	case "", "0644":
	case "0600":
		mode = 0600
	default:
		return failed("mode must be 0600 or 0644")
	}
	if d := pol.CheckPathWrite(target); !d.Allowed {
		return deniedOps(d), false
	}
	timeout := time.Duration(payload.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	if d := pol.CheckTimeout(timeout); !d.Allowed {
		return deniedOps(d), false
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dir := artifactDirectory(cfg, dataDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return failed("create artifact directory: " + err.Error())
	}
	workDir, err := os.MkdirTemp(dir, "distribution-*")
	if err != nil {
		return failed("create work dir: " + err.Error())
	}
	defer func() { _ = os.RemoveAll(workDir) }()
	tmp := filepath.Join(workDir, "payload.bin")
	if err := downloadTaskArtifact(runCtx, client, agentID, payload.ArtifactID, "", tmp); err != nil {
		return failed("download artifact: " + err.Error())
	}
	if err := verifySHA256(tmp, payload.SHA256); err != nil {
		return failed(err.Error())
	}
	size, err := placeArtifact(tmp, root, rel, mode)
	if err != nil {
		return failed("install artifact: " + err.Error())
	}
	result, _ := json.Marshal(map[string]any{
		"target_path": target, "bytes": size, "mode": fmt.Sprintf("%04o", mode), "sha256": payload.SHA256,
	})
	log.Info("file_distribute finished", "target", target, "bytes", size)
	return OpsReport{Status: "success", Message: "file distributed", Result: result}, false
}

// Both the allowlist and the local path policy must permit the destination.
// Directory descriptors protect the final rename against concurrent path swaps.
func distributionPath(roots []string, target string) (string, string, bool) {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return "", "", false
	}
	for _, root := range roots {
		root = filepath.Clean(root)
		if !filepath.IsAbs(root) || filepath.Dir(root) == root {
			continue
		}
		rel, err := filepath.Rel(root, target)
		if err == nil && filepath.IsLocal(rel) && rel != "." {
			return root, rel, true
		}
	}
	return "", "", false
}
func placeArtifact(src, root, rel string, mode os.FileMode) (int64, error) {
	if !filepath.IsLocal(rel) || rel == "." || filepath.Clean(rel) != rel {
		return 0, errors.New("invalid path")
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || canonical != root {
		return 0, errors.New("distribution root must be an existing real directory")
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	// Refuse symlinked directories even inside root, so path deny rules remain meaningful.
	dir := filepath.Dir(rel)
	if dir != "." {
		for _, part := range strings.Split(dir, string(filepath.Separator)) {
			if err := r.Mkdir(part, 0755); err != nil && !errors.Is(err, os.ErrExist) {
				return 0, err
			}
			st, err := r.Lstat(part)
			if err != nil || !st.IsDir() {
				return 0, errors.New("invalid distribution directory")
			}
			child, err := r.OpenRoot(part)
			if err != nil {
				return 0, err
			}
			defer child.Close()
			r = child
		}
	}
	name := filepath.Base(rel)
	if st, err := r.Lstat(name); err == nil && !st.Mode().IsRegular() {
		return 0, errors.New("destination is not a regular file")
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return 0, err
	}
	temp := ".distribution-" + hex.EncodeToString(salt[:])
	out, err := r.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Remove(temp) }()
	n, err := io.Copy(out, in)
	if err == nil {
		err = out.Chmod(mode)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	return n, r.Rename(temp, name)
}
