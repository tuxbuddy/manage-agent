# 插件开发指引

本文档基于 `plugins/sample` 示例插件，介绍如何在 `manage-agent` 体系下从 0 编写并运行一个最小可用的采集插件。示例代码 40+ 行，只包含"构造指标 → 推送给 agent"这一条主链路，非常适合作为新插件的起步模板。

---

## 1. 插件在 manage-agent 中的位置

`manage-agent` 运行在受管机器上，向管控端上报采集数据。第三方"插件"是独立进程，通过一个本机 Unix Domain Socket 把采集到的数据推送给 agent，再由 agent 转发到后端。

数据流示意：

```mermaid
flowchart LR
    A[插件进程<br/>sample] -- Unix Socket --> B[manage-agent]
    B -- 上行链路 --> C[旧系统 后端]
```

关键约定：

- 通信通道：`/opt/manage-agent/var/chan.sock`，这个文件依赖于manage-agent创建。
- 消息帧格式：`[64 字节插件名(不足补 0)] + [4 字节大端数据长度] + [数据]`。
- 单帧数据上限：200 KB（`sdk.MaxDataLen`）。
- 数据序列化：使用 `旧系统` 定义的 protobuf 结构；指标类数据封装在 `agent.PluginData` 中，`DataType = TMMetricsType`，再经 zlib 压缩后发送。

以上所有细节都被 SDK 屏蔽掉了，插件开发者只需调用 `sdk.PushMetricsData` 即可。

---

## 2. 目录结构

```
plugins/sample/
├── go.mod       # 插件独立的 Go module
├── go.sum       # 依赖校验和
├── main.go      # 入口，构造数据并调用 SDK 推送
├── sample.yml   # 插件在 manage-agent 中的注册配置（cron、超时、开关等）
└── README.md    # 说明文档
```

单个插件就是一个独立的 Go module + 一个可执行程序。构建产物是一个普通的 Linux 二进制，由 manage-agent 按 `sample.yml` 中的配置拉起，或以 systemd/cron 等方式独立运行。

---

## 3. `go.mod` 说明

[go.mod](./go.mod) 的核心内容：

```go
module sample

go 1.27.0

require (
   github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
   github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0 // indirect
   google.golang.org/protobuf v1.36.11 // indirect
)
```

两个必备依赖：

| 依赖 | 用途 |
| --- | --- |
| `github.com/tuxbuddy/manage-agent/plugins/sdk` | 插件 → agent 的推送 SDK，封装了协议帧、压缩、socket 发送 |
| `github.com/tuxbuddy/manage-agent/plugins/protocol` | 提供 `agent.MetricsData` / `agent.MetricGroup` / `agent.Metric` 等 protobuf 类型 |

---

## 4. 示例代码解读

完整代码见 [main.go](./main.go)。核心逻辑：

```go
strData := "hello world"
numData := 1.234
metricsData := &agent.MetricsData{
   Groups: []*agent.MetricGroup{
      &agent.MetricGroup{
         Name: "heartbeat group",
         Metrics: []*agent.Metric{
            &agent.Metric{
               Name:     "str-metric",
               TsNs:     uint64(time.Now().UnixNano()),
               StrValue: &strData,
            },
            &agent.Metric{
               Name:     "num-metric",
               NumValue: &numData,
            },
         },
      },
   },
}
err := sdk.PushMetricsData("sample", "v0.0.1", map[string]string{
   "attr1": "value1",
   "attr2": "value2",
   }, metricsData)
```

分三步：

1. **构造指标**：把要上报的数据组织成 `MetricsData → MetricGroup → Metric` 三层结构。
2. **调用 SDK**：`PushMetricsData(pluginName, version, attr, metricsData)`。
3. **处理错误**：SDK 返回的 error 全部带有上下文信息，可直接打印或写日志。

---

## 5. 数据模型详解

`sdk.PushMetricsData` 使用的 protobuf 结构层级如下：

```mermaid
flowchart TD
    PD[PluginData<br/>name/version/attr/data_type=TMMetricsType] --> MD[MetricsData<br/>ts_ns / groups]
    MD --> MG[MetricGroup<br/>name]
    MG --> M[Metric<br/>name / value / tags]
```

### 5.1 `PluginData`（由 SDK 自动填充）

| 字段 | 说明 |
| --- | --- |
| `name` | 插件名，取自 `PushMetricsData` 的第 1 个参数 |
| `version` | 插件版本，取自 `PushMetricsData` 的第 2 个参数 |
| `attr` | 扩展属性；SDK 会自动补一个 `uuid` 字段（读取 `/sys/class/dmi/id/product_uuid`，失败时回退到 `/etc/machine-id`） |
| `data_type` | 固定为 `TMMetricsType` |
| `data` | 序列化后的 `MetricsData` 字节流 |

### 5.2 `MetricsData` / `MetricGroup`

- `MetricsData.ts_ns`：可选，纳秒 UNIX 时间戳。示例中未填，可由后端补齐或按需自行填写。
- `MetricsData.Groups`：一次可上报多个分组。
- `MetricGroup.Name`：分组名，用于在后端做维度归类。

### 5.3 `Metric` 字段选择

一个 `Metric` 表示一个指标点：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `Name` | `string` | 指标名 |
| `Ts_ns` | `fixed64` | 可选，纳秒时间戳 |
| `MinValue` | `*float32` | 4 字节浮点值（可选） |
| `NumValue` | `*float64` | 8 字节浮点值（可选） |
| `StrValue` | `*string` | 字符串值（可选） |
| `Tags` | `map<string,string>` | 维度标签；上报错误时约定使用 `tags["error"]=err_msg` |

**注意**：`MinValue / NumValue / StrValue` 三选一填充；如果没采集到有效值，全部留空即可。JS 前端会因精度问题在超过 `2^53-1` 时丢精度，此时应使用 `StrValue` 上报。

---

## 6. SDK API 一览

来自 [sdk/push.go](../sdk/push.go)：

```go
// 推荐入口：构造好 MetricsData 后调用即可
func PushMetricsData(
    pluginName string,
    version    string,
    attr       map[string]string,
    metricData *agent.MetricsData,
) error

// 底层通用推送：直接发送原始字节流（一般不需要用）
func Push(pluginName string, data []byte) error
```

常量与可调参数：

| 名称 | 说明 |
| --- | --- |
| `sdk.PluginNameLen = 64` | 插件名字段固定长度；`pluginName` 字节数不能超过 64 |
| `sdk.MaxDataLen = 200 * 1024` | 单次发送数据的最大字节数 |
| `sdk.DefaultSocketPath = "/opt/manage-agent/var/chan.sock"` | 默认 socket 路径 |
| `sdk.SocketPath` | 全局可写变量，测试或本地联调时可临时改成自定义路径 |

### 入参校验规则

- `data` 不能为空，且不能超过 `MaxDataLen`；
- `pluginName` 不能为空，且不能超过 `PluginNameLen`；
- 违反任一规则会返回带上下文的错误。

---

## 7. 编写一个新插件的推荐步骤

1. 在 `plugins/` 下新建目录，如 `plugins/my-plugin/`。
2. 在该目录执行 `go mod init <module-name>`（可自定义 module 名，无需和目录名一致）。
3. 在 `require` 中加入以下两个依赖：
   - `github.com/tuxbuddy/manage-agent/plugins/sdk`
   - `github.com/tuxbuddy/manage-agent/plugins/protocol`
4. 编写 `main.go`：
   - 定期（例如 `time.Ticker`）或按事件触发采集逻辑；
   - 把采集结果按 `MetricsData → MetricGroup → Metric` 组织；
   - 调用 `sdk.PushMetricsData(name, version, attr, metricsData)`；
   - 处理错误并写入日志。
5. `go build -o my-plugin` 生成二进制。
6. 部署到目标机器，与 `manage-agent` 一起运行。

### 建议的最小骨架

```go
package main

import (
    "fmt"
    "time"

    "github.com/tuxbuddy/manage-agent/plugins/sdk"
    "github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

const (
    pluginName    = "my-plugin"
    pluginVersion = "v0.0.1"
    interval      = 10 * time.Second
)

func collect() *agent.MetricsData {
    val := 1.0
    return &agent.MetricsData{
        Ts_ns: uint64(time.Now().UnixNano()),
        Groups: []*agent.MetricGroup{
            {
                Name: "example",
                Metrics: []*agent.Metric{
                    {
                        Name:     "example_metric",
                        NumValue: &val,
                        Tags:     map[string]string{"host": "local"},
                    },
                },
            },
        },
    }
}

func main() {
    ticker := time.NewTicker(interval)
    defer ticker.Stop()

    for {
        <-ticker.C
        data := collect()
        if err := sdk.PushMetricsData(pluginName, pluginVersion, map[string]string{
            "os": "linux",
        }, data); err != nil {
            fmt.Printf("push failed: %v\n", err)
        }
    }
}
```

---

## 8. 常见问题

**Q1：为什么运行报 `failed to connect to /opt/manage-agent/var/chan.sock`？**
A：说明本机没有正在运行的 `manage-agent`，或 socket 路径不同。可通过修改 `sdk.SocketPath` 指向实际路径。

**Q2：一次能发多大数据？**
A：受 `sdk.MaxDataLen = 200KB` 限制，`PushMetricsData`会进行压缩，如果直接使用`Push`需要调用侧考虑是否压缩。指标很多时应分批调用 `PushMetricsData`。

**Q3：插件名有什么限制？**
A：字节长度不能超过 64；协议头会用 0 填充到 64 字节。推荐使用小写字母、数字和 `-`。

**Q4：`attr` 参数会被如何使用？**
A：SDK 会在内部构造一个新 map，拷贝你传入的 `attr` 后再追加 `uuid`（机器唯一标识，读 `/sys/class/dmi/id/product_uuid`，失败时回退 `/etc/machine-id`），然后随 `PluginData.Attr` 一并送到后端，可用作数据的扩展维度（如 `ip`、`os_name`、`kernel`、`arch` 等）。SDK **不会修改**你传入的 map：可以放心复用同一个 map（例如循环采集场景），既不会被残留 `uuid`，也不会被意外篡改。

---

## 9. 插件配置 `sample.yml`

一个插件除了可执行文件之外，还需要一份 YAML 配置来告诉 manage-agent："这个插件叫什么名字、可执行文件在哪里、按什么周期拉起、超时多久、是否随 agent 启动"。

示例插件的完整配置（[sample.yml](../sample/sample.yml)）：

```yaml
name: sample
cron: "R(0-59) R(0-59) R(0-23) * * ?"
exec_path: /opt/manage-agent/plugins/sample/sample
args:
timeout: 10
enable: true
run_on_boot: true
version: v1.0.0
```

### 9.1 放置位置

- manage-agent 启动时会扫描 `config.yaml` 中 `plugins_conf_dir` 指定的目录（`etc/config.yaml.example` 中的示例路径为 `/opt/manage-agent/plugin-conf`），把该目录下每个 yaml 文件都当作一个插件配置文件读入。
- 每个插件对应一个 yaml 文件，文件名不影响加载（真正生效的是 `name` 字段），但**同一 `name` 不能重复注册**，否则 agent 启动会报错。
- 校验失败（如 `exec_path` 不存在、`cron` 非法等）的插件会被跳过，不影响其他插件加载。

### 9.2 字段说明

| 字段 | 类型 | 是否必填 | 说明 |
| --- | --- | --- | --- |
| `name` | string | 必填 | 插件唯一名称，agent 内部以此作为 key；建议使用小写字母 / 数字 / `-` / `_` |
| `version` | string | 可选 | 插件版本，用于运维展示（与 `PushMetricsData` 的 version 参数各自独立） |
| `exec_path` | string | 必填 | 插件可执行文件的绝对路径，启动前会检查文件是否存在 |
| `args` | string | 可选 | 传给可执行文件的参数字符串，按空白分隔 |
| `cron` | string | 必填 | 调度表达式，见下方 [9.3](#93-cron-表达式) |
| `timeout` | int | 可选 | 单次执行的超时时间，单位秒；见下方 [9.4](#94-timeout-语义) |
| `enable` | bool | 可选 | 是否启用插件（自动启动总开关）；`false` 时既不按 cron 调度，也不执行 `run_on_boot`（仍可手动触发一次） |
| `run_on_boot` | bool | 可选 | 是否在 agent 启动时立刻拉起一次（仅对 `enable=true` 生效）；对常驻进程尤其有用 |

### 9.3 cron 表达式

- 标准格式为 **5 段**：`分 时 日 月 周`（内部使用 `github.com/oekit/pkg/timex/cron` 方言）；也支持 `@every 5m` 这类固定间隔写法。
- 存量的 6 段（`秒 分 时 日 月 周`）写法仍然兼容：agent 加载配置时由 `NormalizeCronSpec`（`internal/plugin/plugin.go`）自动收敛为 5 段：
  - 常量秒位（含 `R()` 展开后的随机秒）→ 剥掉秒位，折算为等值的**固定运行时抖动**（jitter），由调度循环在每次到点后追加，错峰语义不变；
  - 非常量秒位（如 `*/10 * * * * *` 这类秒级周期）→ 同样剥掉秒位并**降级为分钟粒度**，agent 打印告警（`cron seconds field dropped: sub-minute cadence degrades to minute granularity`）。请勿依赖秒级调度：需要固定间隔请改用 `@every`；
  - Quartz 遗留的 `?`（日 / 周「无具体值」）按 `*` 处理。
- 支持 `R(min-max)` 随机范围语法：agent 加载配置时会一次性把它替换成 `[min, max]` 之间的一个整数，并在进程生命周期内保持不变；用来把不同机器的执行时间打散，避免"整点抖动"。
- 直接写标准 5 段表达式也可以，例如 `*/6 * * * *`（每 6 分钟一次）。
- 旧 6 段写法迁移到 5 段的示例：
  - `R(0-59) R(0-59) R(0-23) * * ?`（每天随机时分秒一次）→ `R(0-59) R(0-23) * * *`（每天随机时分一次，秒级错峰由随机分位承担；写法收敛后语义基本等价）。
  - `0 30 2 * * ?`（每天 02:30:00）→ `30 2 * * *`。
  - `*/30 * * * * *`（每 30 秒）→ 会被静默降级为每分钟并告警；确需 30 秒间隔请改为 `@every 30s`。

### 9.4 `timeout` 语义

- `timeout > 0`：单次执行超过该秒数会被 agent 强杀（SIGKILL 到进程组），下一轮 cron 触发时再重新拉起；
- `timeout == 0`：**不是**"等待进程自然退出"。`RunningPlugin.IsTimeout()` 对 `timeout >= 0` 统一按"启动时间 + `timeout` 秒"判定，监控循环每 1 秒扫描一次，因此 `timeout: 0` 的进程启动后最多约 1 秒就会被判定超时并强杀。**建议显式配置**：短任务给足执行时间的正数，常驻进程用 `-1`，不要依赖 `timeout: 0`；
- `timeout < 0`：视为**常驻进程**，永不超时；cron 到点时若进程仍在运行则跳过本次拉起。注意：常驻进程退出后**并不会秒级自动守护重启**——重新拉起发生在下一个 cron 槽位，cron 周期越长等待越久（如每天一次则最多等一天）；真正的秒级常驻守护见 #7；
- 上限为 7200 秒，超过会被强制截断为 7200 并打印告警。

### 9.5 `enable` 与 `run_on_boot` 的组合行为

| enable | run_on_boot | 效果 |
| --- | --- | --- |
| true | true | agent 启动时立即拉起一次，之后按 cron 周期调度 |
| true | false | 只按 cron 周期调度 |
| false | true | 插件处于禁用状态，agent 启动时不拉起，也不按 cron 调度；需要时可手动触发一次 |
| false | false | 禁用该插件，agent 不会自动拉起，也不按 cron 调度 |

> 说明：`enable` 是自动启动的总开关。早期版本曾在 `enable=false` 时仍执行 `run_on_boot`（用于一次性初始化脚本）；现版本统一为「禁用即不自动启动」，避免在控制台禁用插件并重启 agent 后插件被重新拉起。一次性初始化任务可设为 `enable=true`、`run_on_boot=true` 并保留合法 cron，或通过控制面 / `RunNow` 手动触发。

### 9.6 部署建议

1. 把编译产物放到 `exec_path` 指向的位置，例如 `/opt/manage-agent/plugins/sample/sample`；
2. 把 `sample.yml` 放到 `plugins_conf_dir` 目录（如 `/opt/manage-agent/plugin-conf/`）；
3. 重启 manage-agent，或等待其自动加载；
4. 通过 agent 日志确认插件是否被识别（关键字：`Loaded plugin`、`Running plugin`）。

---

## 10. 参考

- 示例插件源码：[plugins/sample/main.go](../sample/main.go)
- 示例插件配置：[plugins/sample/sample.yml](../sample/sample.yml)
- 推送 SDK：[plugins/sdk/push.go](../sdk/push.go)
- 插件管理器：[internal/plugin/plugin.go](../../internal/plugin/plugin.go)、[internal/plugin/manager.go](../../internal/plugin/manager.go)
- 更完整的插件范例：`plugins/os-monitor/`、`plugins/sysinfo-collector/`
