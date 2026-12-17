# 特权执行面与普通采集面的隔离（issue #5）

## 两个执行面

| | 普通采集面 | 特权执行面 |
| --- | --- | --- |
| 入口 | 插件子进程（SDK → Unix socket）、内置指标/清单采集、容器内命令通道 | `command_host_root` 生效时的命令通道（chroot 到宿主机根） |
| 权限 | 只读、默认继承 agent 身份（可配置 `run_as_uid`/`run_as_gid` 降权） | 宿主机视角，可读宿主任意路径（白名单内） |
| 输入 | 插件遥测字节流（`datachan` 只转发数据，无执行语义） | 控制面命令行，**必须命中 argv 白名单** |
| 失败影响 | 丢数据 | 可触碰宿主机 → 全部最小化 + 审计 |

## 特权面最小化（不接受任意 shell 字符串）

`internal/httpreport/privileged.go`：

1. **白名单匹配**：命令行按空白切 token，与模式逐 token 对齐（单 token
   glob，token 数必须相等）。内置集合只覆盖只读诊断（df / free / uptime /
   dmesg / tail、cat 限只读目录前缀 / journalctl / ps / systemctl 只读子命令 /
   ip / ss / ping / ethtool -S / auditctl / aureport / head / lsblk / mount /
   uname / hostname / date）。目录前缀形态（`/var/log/*` 等）按前缀匹配
   且 token 先 `path.Clean`——嵌套子路径放行、`..` 穿越拒绝（issue #60）。
2. **扩展与收紧**：`control_plane.command_host_allow` 追加放行形态，
   `control_plane.command_host_deny` 命中即拒（优先于白名单）。
3. **元字符硬闸**：任何 token 含 `; | & \` $ > < ( )` 一律拒绝——管道、
   顺序执行、命令替换、重定向这些提权链形态在进入匹配之前就被挡掉；
   换行/回车同样一律拒绝（sh 按换行分隔命令，`df -h\nid` 会绕过 token
   对齐，issue #60 复核封死）。控制面渲染的参数带单引号，白名单按
   **去引号后**的 argv 形态匹配（`dequoteToken`）——去引号只影响匹配，
   元字符闸门仍扫原始 token，引号藏不住 `;$()`。
4. **默认拒绝**：未命中白名单的命令以结构化回执拒绝
   （`denied` + `DENIED_BY_HOST_WHITELIST: <原因>`，原因里写清改哪个配置
   `control_plane.command_host_allow`、由谁改（节点管理员经配置下发）），
   绝不执行。
5. **审计**：允许与拒绝都写结构化日志（`privileged command audit`,
   `plane=host`, 含 action_id / command / allowed / reason），叠加节点本地
   策略（manage-agent#29）与 `execute_commands` 总开关，构成 Capability
   Contract 的节点侧半边：控制面授意 + 本地白名单 + 本地策略三者齐备才放行。

## 采集面边界

- 插件进程与管理面的唯一通路是 `PluginController`（Snapshot / RunNow /
  StopNow / SetEnabled / Reload）——**没有任何命令执行入口**（Reload 只从
  本地清单重读并重启目标插件）；
  `TestPluginControllerSurfaceCannotExecuteCommands` 会在接口新增执行类
  方法时失败，防止采集面意外获得执行能力。
- 插件数据链路（SDK → Unix socket → datachan → 上报）只搬运字节，
  不存在「插件 → 执行命令」的消息通路。
- 插件 YAML 支持 `run_as_uid` / `run_as_gid`：普通采集插件以非特权身份
  运行（只声明 uid 时 gid 取同值）；需要特权的探针类插件留空即继承
  agent 身份。非 root agent 配置降权身份会启动失败并原样上抛。

## 验证记录：「采集面被攻破 ⇒ 无法获得宿主机特权」

`internal/httpreport/privileged_test.go` 与 `internal/plugin/privilege_test.go`：

- `TestCheckHostCommand`：`;` 链（`df; chmod 777 /etc/shadow`）、管道
  （`dmesg | grep -i fail`）、命令替换（`cat $(find / -name shadow)`）、
  重定向（`df > /etc/passwd`）、`&&` 链全部被元字符硬闸拒绝；token 数
  不匹配的变体被白名单拒绝；deny 模式优先于 allow。
- `TestCheckHostCommandBuiltinForms`（issue #60）：控制面 11 个内置命令
  渲染后的 argv 形态（含 Render 的单引号参数）逐条过闸门——两仓跨仓
  契约，改任一侧内置模板/白名单都会让对侧测试变红。
- `TestCheckHostCommandNewlineBypass`（issue #60）：`df -h\nid` 这类
  换行分隔的双命令被硬闸拒绝（换行是 sh 命令分隔符，曾可绕过 token 对齐）。
- `TestCheckHostCommandQuoteHandling`（issue #60）：引号内元字符仍拒、
  `/var/log/../../etc/shadow` 穿越 Clean 后拒、未闭合引号不放宽。
- `TestCommandWorker_HostPlaneWhitelist`：特权面上白名单外的命令得到
  结构化 `denied` 回执且进程未启动；白名单内命令通过闸门。
- `TestPluginControllerSurfaceCannotExecuteCommands`：采集面控制接口
  面积锁定为 4 个生命周期方法。
- `TestBuildSysProcAttrDropPrivileges`：`run_as_uid`/`run_as_gid` 正确
  传导到子进程 Credential。

限制（如实声明）：白名单按 `strings.Fields` 切 token，不理解引号内的
空格；特权面整体仍以 agent 容器的权限运行（k8s 部署边界见下），命令
执行前还必须通过策略引擎——白名单是必要条件而非充分条件。

## k8s 部署权限边界（不默认全特权）

- DaemonSet **不要**默认 `privileged: true`；仅当确需 BPF 等内核能力时
  按插件逐个授予，普通采集插件以 `run_as_uid` 降权。
- 宿主机根按只读挂载（`/host:ro`）足以支撑内置只读诊断白名单；需要写
  宿主机的运维动作（config_push 等）不应走特权命令通道。
- `command_host_root` 只在确实需要宿主机视角排障时配置；不配置即退回
  容器内执行（历史行为），特权面完全关闭。
