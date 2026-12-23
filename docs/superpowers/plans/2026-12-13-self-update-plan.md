# manage-agent 独立自助升级（self-update）实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给 manage-agent 增加一条独立于控制面任务与 SSH 的自助升级通道：agent 主动拉版本清单，自行完成下载 → 三重校验 → 原子替换 → 重启 → 健康确认 → 失败自动回滚。

**Architecture:** 新增独立包 `internal/selfupdate`（不依赖 `internal/upgrade` 帧协议，也不依赖 `internal/httpreport` 的 ops 任务），职责按文件切开：清单与选择策略、密钥与验签、下载、替换与回滚、启动期自愈、事件流水、轮询编排。接线点在 `cmd/manage-agent/main.go`：进程早期做启动期自愈判定（可能回滚），随后起一个独立 goroutine 跑轮询 loop。

**Tech Stack:** Go 1.27，标准库（`crypto/ed25519`、`crypto/sha256`、`net/http`、`encoding/pem`、`encoding/json`），日志用 `github.com/oekit/logx`，测试用标准库 `testing` + `httptest`。

**规格来源：** `docs/superpowers/specs/2026-12-13-self-update-design.md`（PR #39），实现必须与规格逐条对齐。

## Global Constraints

- 只在 `manage-agent` 仓实现；控制面侧（清单发布端点、事件上报端点）属 M4，另仓另期。
- 适用范围仅 **systemd 直装的裸机 / VM**。容器（DaemonSet / docker）形态下**恒拒绝自更新**，只记 `deferred` 事件。
- `sha256` 为空 → **必须拒绝**，不得复刻 `internal/httpreport/ops_exec.go:692-696` 的空值放行。
- `signature` 为空、`key_id` 未知、key 已吊销 → 一律拒绝升级，保留当前版本。
- 清单按**条目**签名（`agent-release-manifest/v1`），签名原文 = 条目的确定性 JSON 序列化（固定字段顺序）。
- 不引入新依赖：版本比较、签名、下载、替换全部用标准库手写。
- 事件必须先落本地 journal（`<data_dir>/selfupdate/journal.jsonl`），断网不丢。
- 默认关闭：`self_update.enabled` 缺省 false。
- 旧通道 ① ② 行为**不改**（本 PR 不动 `internal/upgrade` 与 `internal/httpreport`）。
- 每次提交只 add 本任务涉及的文件路径；一轮做完提交并推送 `origin`。
- 门禁：`gofmt -l` 无输出、`go vet ./...` 通过、`go test ./... -race -count=1` 全绿、`internal/selfupdate` 行覆盖率 ≥ 80%。

## File Structure

| 文件 | 职责 |
|---|---|
| `internal/selfupdate/version.go` | 语义化版本比较（含 `v` 前缀与预发布后缀） |
| `internal/selfupdate/manifest.go` | 清单结构、解析、条目校验、确定性序列化、选择策略 |
| `internal/selfupdate/keys.go` | keyring 加载/热加载、吊销、交叉签名引入新 key |
| `internal/selfupdate/verify.go` | sha256 必填校验、ed25519 验签、ELF 头与架构检查 |
| `internal/selfupdate/download.go` | HTTPS 下载、断点续传、磁盘预检 |
| `internal/selfupdate/swap.go` | 备份、原子替换、回滚、chattr 保护的可写窗口 |
| `internal/selfupdate/pending.go` | pending/success/blocked 状态的读写与启动期自愈判定 |
| `internal/selfupdate/journal.go` | 事件流水（JSONL）与事件 id |
| `internal/selfupdate/container.go` | 容器形态判定（纯函数、可注入文件系统） |
| `internal/selfupdate/loop.go` | 轮询编排：拉清单 → 选择 → 下载 → 校验 → 替换 → 退出 |
| `internal/config/config.go` | 新增 `SelfUpdateConfig` 及缺省值 |
| `cmd/manage-agent/main.go` | 启动期自愈 + 启动自更新 loop |
| `cmd/manage-agent/hotconfig.go` | 登记 `self_update.*` 可热生效字段 |
| `docs/deployment.md` / `README.md` / `etc/config.yaml.example` | 运维文档与配置样例 |

---

### Task 1: 版本比较

**Files:**
- Create: `internal/selfupdate/version.go`
- Test: `internal/selfupdate/version_test.go`

**Interfaces:**
- Produces: `func CompareVersions(a, b string) int`（a<b 返回 -1，相等 0，a>b 返回 1）；`func IsPrerelease(v string) bool`

- [ ] **Step 1: 写失败测试**

```go
func TestCompareVersions(t *testing.T) {
	cases := []struct{ a, b string; want int }{
		{"0.3.0", "0.2.9", 1},
		{"0.10.0", "0.9.0", 1},
		{"0.3.0-alpha", "0.3.0", -1},
		{"v0.3.0", "0.3.0", 0},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"0.3.0-beta", "0.3.0-alpha", 1},
		{"1.0.0", "1.0", 0},
		{"", "0.0.0", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Fatalf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
```

- [ ] **Step 2: 跑测试确认失败**：`go test ./internal/selfupdate/ -run TestCompareVersions` → FAIL（包不存在）
- [ ] **Step 3: 实现** `version.go`：剥 `v` 前缀 → 按 `.` 切数字段（缺位补 0）→ 数字段逐段按整数比较 → 有预发布后缀者低于同数字正式版 → 预发布段按 semver 规则（数字段 < 字母段，点分逐段比）。无法解析的字符串按 `0.0.0` 处理。
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**：`git add internal/selfupdate/version.go internal/selfupdate/version_test.go && git commit -m "feat(selfupdate): 版本比较"`

---

### Task 2: 清单解析与选择策略

**Files:**
- Create: `internal/selfupdate/manifest.go`
- Test: `internal/selfupdate/manifest_test.go`

**Interfaces:**
- Consumes: `CompareVersions`（Task 1）
- Produces:
  ```go
  const ManifestSchema = "agent-release-manifest/v1"
  type Release struct { Version, OS, Arch, URL, SHA256, Signature, KeyID, MinAgentVersion, Notes string; Size int64; ReleasedAt time.Time }
  type Manifest struct { Schema, Channel string; GeneratedAt time.Time; Releases []Release }
  func ParseManifest(raw []byte) (*Manifest, error)
  func (r Release) CanonicalBytes() ([]byte, error)
  func (r Release) Validate() error
  type SelectOptions struct { CurrentVersion, Channel, OS, Arch, MaxVersion string; AllowDowngrade bool; Blocked map[string]bool }
  type SkipReason struct { Version, Reason string }
  type Decision struct { Release *Release; Reason string; Skipped []SkipReason }
  func (m *Manifest) Select(opts SelectOptions) Decision
  func BlockKey(version, sha256 string) string
  ```

- [ ] **Step 1: 写失败测试**（表驱动，覆盖：schema 不匹配报错；条目缺 sha256/signature/key_id/url 被跳过并给出 Reason；arch/os 不匹配跳过；channel 不匹配跳过；`max_version` 生效；`min_agent_version` 生效；blocked 跳过；同版本 → `Release==nil, Reason=="up_to_date"`；候选版本高于当前 → 选中；低于当前且不允许降级 → 跳过；`CanonicalBytes` 对同一逻辑条目产出相同字节）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
  - `ParseManifest`：`json.Unmarshal` + `Schema != ManifestSchema` → 错误。
  - `Release.Validate`：version/os/arch/url/sha256(64 位 hex)/signature(base64 可解)/key_id 非空；url scheme 必须 https。
  - `CanonicalBytes`：用**固定字段顺序的专用 struct**（不复用 Release 的 omitempty 行为）`json.Marshal`，保证同一逻辑条目字节恒定；单测里用固定向量锁定。
  - `Select`：先过滤无效条目（记 Skipped），再按 channel/os/arch、版本比较、max/min 版本、blocked 过滤，取版本最高者。
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**：`git commit -m "feat(selfupdate): 清单解析、条目校验与选择策略"`

---

### Task 3: keyring、吊销与交叉信任

**Files:**
- Create: `internal/selfupdate/keys.go`
- Test: `internal/selfupdate/keys_test.go`

**Interfaces:**
- Produces:
  ```go
  func KeyIDFor(pub ed25519.PublicKey) string            // sha256(DER) 前 16 位 hex
  type Keyring struct { keys map[string]ed25519.PublicKey }
  func LoadKeyringPEM(pemBytes []byte) (*Keyring, error)
  func (k *Keyring) Lookup(keyID string) (ed25519.PublicKey, bool)
  func (k *Keyring) Add(pub ed25519.PublicKey) string
  type KeyStatement struct { KeyID, PublicKeyPEM, SignedBy, Signature string }
  func (k *Keyring) AcceptStatement(st KeyStatement) error
  type KeyringStore struct { Path, RevokedPath string }
  func (s *KeyringStore) Get() (*Keyring, error)   // 按 mtime+size 热加载
  func LoadRevoked(path string) (map[string]bool, error)
  ```

- [ ] **Step 1: 写失败测试**（PEM 解析出 key_id = 指纹前 16 位；`AcceptStatement` 用已信任 key 签名 → 成功引入新 key；用未信任 key 签名 → 失败；吊销列表命中的 key 视为不可用）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（`encoding/pem` 解析 `PUBLIC KEY` block → `x509.ParsePKIXPublicKey` → 断言 `ed25519.PublicKey`；`AcceptStatement` 对 `KeyStatement{KeyID, PublicKeyPEM}` 的确定性 JSON 验签）
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 4: 三重校验

**Files:**
- Create: `internal/selfupdate/verify.go`
- Test: `internal/selfupdate/verify_test.go`

**Interfaces:**
- Consumes: `Release.CanonicalBytes`（Task 2）、`Keyring.Lookup`（Task 3）
- Produces:
  ```go
  func VerifySHA256File(path, expected string) error      // expected 为空 → error
  func VerifyReleaseSignature(r Release, kr *Keyring) error
  func VerifyBinaryShape(path, arch string, size int64) error
  func SignRelease(r Release, priv ed25519.PrivateKey) (string, error) // 测试与发布工具用
  ```

- [ ] **Step 1: 写失败测试**（sha256 正确/错误/空期望值；签名正确/篡改条目/未知 key_id；ELF 头检查：非 ELF 拒绝、arch 不匹配拒绝、size 不匹配拒绝）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（ELF：`\x7fELF` 魔数 + 64 位 class + e_machine：amd64=62、arm64=183；其它 arch 返回「不支持的架构」错误）
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 5: 下载

**Files:**
- Create: `internal/selfupdate/download.go`
- Test: `internal/selfupdate/download_test.go`

**Interfaces:**
- Produces:
  ```go
  type Downloader struct { Client *http.Client; Timeout time.Duration; MinFreeMB int64; StatFS func(path string) (freeBytes uint64, err error) }
  func (d *Downloader) Download(ctx context.Context, url, dest string) (sha256hex string, err error)
  ```
  行为：写 `<dest>.part`；已存在 `.part` 时带 `Range` 续传（服务端返回 206 则追加，否则重置重下）；下载完成后整文件算 sha256 并 rename 为 `dest`；空间不足（`MinFreeMB` 或 `size*2`）直接报错。

- [ ] **Step 1: 写失败测试**（`httptest` 服务：正常下载；断点续传——先返回部分内容再返回 206；空间不足报错；超时报错）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 6: 替换与回滚

**Files:**
- Create: `internal/selfupdate/swap.go`
- Test: `internal/selfupdate/swap_test.go`

**Interfaces:**
- Produces:
  ```go
  type Swapper struct { ExecPath, PrevPath string; Protect func(dir string) error; Unprotect func(dir string) error }
  func (s *Swapper) Backup() error
  func (s *Swapper) Replace(staged string) error
  func (s *Swapper) Rollback() error
  ```
  行为：`Backup` 把 ExecPath 复制为 PrevPath（先写 `.tmp` 再 rename）；`Replace` 先 `Unprotect(execDir)` → chmod 0755 → 同分区 rename，跨分区 copy+fsync+rename → `Protect(execDir)`；`Rollback` 用 PrevPath 覆盖 ExecPath（同样走可写窗口）。**chattr 保护是既有事实**（`cmd/manage-agent/main.go:265` 对 `/opt/manage-agent` 执行 `chattr +i`），不解除就写不进去。

- [ ] **Step 1: 写失败测试**（备份后 PrevPath 与 ExecPath 内容一致；替换后 ExecPath 内容等于 staged、权限 0755；回滚后 ExecPath 恢复旧内容；替换失败时旧二进制完好）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 7: 事件流水

**Files:**
- Create: `internal/selfupdate/journal.go`
- Test: `internal/selfupdate/journal_test.go`

**Interfaces:**
- Produces:
  ```go
  type Event struct { ID string; TS time.Time; Event, FromVersion, ToVersion, SHA256, KeyID, Channel, Detail string }
  func NewEvent(ev Event) Event   // 填充 ID 与缺省 TS
  type Journal struct { Path string }
  func (j *Journal) Append(e Event) error
  func (j *Journal) Read() ([]Event, error)
  ```

- [ ] **Step 1: 写失败测试**（追加后能读回；事件 id 稳定且 16 位；坏行跳过不 panic）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 8: pending 状态与启动期自愈

**Files:**
- Create: `internal/selfupdate/pending.go`
- Test: `internal/selfupdate/pending_test.go`

**Interfaces:**
- Produces:
  ```go
  type Pending struct { FromVersion, ToVersion, SHA256, KeyID, PrevPath, State string; InstalledAt int64; Attempts int }
  type Store struct { Dir string }
  func (s *Store) PendingPath() string
  func (s *Store) LoadPending() (*Pending, error)
  func (s *Store) SavePending(p *Pending) error
  func (s *Store) MarkRolledBack(p *Pending) error
  func (s *Store) WriteSuccess(p *Pending) error
  func (s *Store) Blocked() (map[string]bool, error)
  func (s *Store) AddBlocked(version, sha256, reason string) error
  type BootstrapResult struct { RolledBack bool; Reason string; Pending *Pending }
  type BootstrapConfig struct { Dir, CurrentVersion string; MaxBootAttempts int; Swapper *Swapper; SelfCheck func() error }
  func Bootstrap(cfg BootstrapConfig) (BootstrapResult, error)
  ```
  语义：无 pending → 正常；`state=rolled_back` → 正常（不再累加 attempts）；否则 `attempts++`，`attempts >= MaxBootAttempts` → 回滚；否则跑 `SelfCheck`，失败 → 回滚；成功 → 写 success 并删除 pending。

- [ ] **Step 1: 写失败测试**（四种分支各一条；回滚后写 blocked 且 pending 状态变为 rolled_back）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 9: 容器形态判定

**Files:**
- Create: `internal/selfupdate/container.go`
- Test: `internal/selfupdate/container_test.go`

**Interfaces:**
- Produces:
  ```go
  type FileSystem interface { Exists(path string) bool; ReadFile(path string) ([]byte, error); Getenv(key string) string }
  type OSFileSystem struct{}
  func DetectContainer(fs FileSystem) bool
  func DetectContainerReason(fs FileSystem) string
  ```
  判定：`/.dockerenv`、`/run/.containerenv`、`/proc/1/cgroup` 含 `docker|kubepods|containerd|libpod`、环境变量 `KUBERNETES_SERVICE_HOST` 非空。

- [ ] **Step 1: 写失败测试**（四种命中各一条 + 都不命中的负例）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 10: 轮询编排

**Files:**
- Create: `internal/selfupdate/loop.go`
- Test: `internal/selfupdate/loop_test.go`

**Interfaces:**
- Consumes: Task 2/4/5/6/7/8/9 全部
- Produces:
  ```go
  type LoopConfig struct {
      Enabled bool
      ManifestURL, Channel, KeysFile, RevokedKeysFile, CAFile string
      InsecureSkipVerify bool
      PollInterval, Jitter, DownloadTimeout time.Duration
      MinFreeMB int64
      MaxVersion string
      AllowDowngrade bool
      AllowInContainer bool
      Dir, ExecPath, PrevPath string
      CurrentVersion string
      ExitFunc func(int)
  }
  type Loop struct { cfg LoopConfig; log logx.Logger; ... }
  func NewLoop(cfg LoopConfig, log logx.Logger) *Loop
  func (l *Loop) RunOnce(ctx context.Context) error
  func (l *Loop) Run(ctx context.Context)
  ```

- [ ] **Step 1: 写失败测试**（`httptest` 提供清单与制品：成功路径 → 下载 → 校验 → 替换 → 写 pending → 调用 ExitFunc；容器形态 → 不替换、只记 deferred；同版本 → no-op 不替换；验签失败 → 不替换）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（顺序严格按规格 §3.1；每步失败都写 journal 事件并返回错误，由 `Run` 做指数退避）
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 11: 配置项

**Files:**
- Modify: `internal/config/config.go`
- Test: `internal/config/config_test.go`（新增用例）

**Interfaces:**
- Produces: `SelfUpdateConfig`（字段与规格 §10 一一对应）+ `Config.SelfUpdate`（yaml tag `self_update`）+ 缺省值函数 `DefaultSelfUpdateConfig()`

- [ ] **Step 1: 写失败测试**（缺省 `enabled=false`；yaml 能解析 `self_update` 段；`ChangedFields` 产出的路径形如 `self_update.enabled`）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 12: 接线

**Files:**
- Modify: `cmd/manage-agent/main.go`
- Modify: `cmd/manage-agent/hotconfig.go`
- Test: `cmd/manage-agent/hotconfig_test.go`（补用例）

**Interfaces:**
- Consumes: `selfupdate.Bootstrap`、`selfupdate.NewLoop`、`config.SelfUpdateConfig`
- Produces: 启动期自愈（早于对外服务）+ 独立 goroutine 轮询 loop；`self_update.enabled` / `self_update.channel` / `self_update.poll_interval_sec` / `self_update.max_version` 登记为热生效字段。

- [ ] **Step 1: 写失败测试**（热生效注册表里存在 `self_update.enabled` 等字段名——`hotconfig_test.go` 已有同类断言，照抄模式）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
  - `main.go`：配置加载后、`if cfg.ControlPlane.Enabled` 分支**之前**做 `selfupdate.Bootstrap`（容器形态跳过），需要回滚时直接 `os.Exit(0)` 让 systemd 拉起旧版本；随后 `go loop.Run(ctx)`。
  - 自更新 loop 在 TCP 模式与 HTTP 模式都要跑（它不依赖任何模式）。
  - `hotconfig.go`：登记热生效字段。
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 13: 文档与配置样例

**Files:**
- Modify: `docs/deployment.md`（新增「8. 自助升级」章节）
- Modify: `README.md`（关键特性补一条）
- Modify: `etc/config.yaml.example`（新增 `self_update` 段，全部注释掉）

- [ ] **Step 1: 写文档**：清单契约、配置项、事件语义、回滚与熔断、容器形态限制、故障排查
- [ ] **Step 2: 提交**：`git commit -m "docs(selfupdate): 自助升级配置与运维说明"`

---

### Task 14: 集成测试（升级回路 + 回滚回路）

**Files:**
- Create: `internal/selfupdate/integration_test.go`

**Interfaces:**
- Produces: 端到端两条回路的自动化验证

- [ ] **Step 1: 写测试**（回路 A：清单 → 下载 → 校验 → 替换 → pending 写入 → 模拟「重启后自检通过」→ pending 清除、版本为新；回路 B：同版本升级 → 模拟「重启后自检失败」→ 自动回滚、版本为旧、blocked 写入）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（用临时目录 + `httptest` 制品服务 + 真实 `Swapper`）
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 全量门禁**：`gofmt -l .`、`go vet ./...`、`go test ./... -race -count=1`、覆盖率检查
- [ ] **Step 6: 提交并推送**：`git commit -m "test(selfupdate): 升级与回滚端到端回路" && git push origin feat/self-update`