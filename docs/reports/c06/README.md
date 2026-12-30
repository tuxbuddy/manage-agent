# C06 · 宿主收发边界与插件空闲开销

[宿主 #138](https://github.com/tuxbuddy/manage-agent/issues/138) · [插件 #14](https://github.com/tuxbuddy/manage-plugins/pull/14) · [服务 #153](https://github.com/tuxbuddy/manage-service/issues/153) · [部署 #52](https://github.com/tuxbuddy/deploy/issues/52)

**停止在样例核验。** [宿主基线](https://github.com/tuxbuddy/manage-agent/commit/acfe33174fef703a79668e03418dcf11565953a5) 的常驻流仅识别已有 BPF 事件和直方图。当前不会自动上报 `security-event/v1`。没有新增传输、落盘或默认启用项。

## 同一批 12 个样本

- [插件原件](https://github.com/tuxbuddy/manage-plugins/blob/b658f60d116a057f1a1c890b5c0919df815367d0/security-sensor/testdata/c06/samples.json) 与[同字节副本](../../../internal/testdata/c06/samples.json)按摘要锁定。样本编号 S101 至 S109、节点代号、接收时间和能力是测试台信息，未改插件线格式。
- [宿主测试](../../../internal/httpreport/security_sensor_test.go) 将 12 行直接交给现有分类器，均为 KindOther，流出口 0。再独立使用现有 PluginData 编码器封装[测试帧](../../../internal/testdata/c06/frames.json)。12 帧逐字节还原原 JSON 紧凑表示，含 3 条插件正常会拒绝的畸形样本。两种队列分类路径都将 46 归为 metrics，不能据此承诺 events 级落盘和恢复。服务端另验类型拒绝和离线台账。
- [清单检查](../../../internal/plugin/security_sensor_test.go) 使用发货配置，仅将可执行文件替换为临时占位。核对开关四种组合，外层关时调度表为零，外层开也不代替内层判断。B06 本地策略回归对启动、停用等请求逐项拒绝。Linux arm64 隔离测试进程通过守护进程 8 项回归，包括退避、熔断、禁用、恢复、优雅退出和超时强制回收。

## 单独计量

使用 Go 1.27.5 构建固定插件，清单与上游 v1.0.0 同字节。Linux 7.0.14-linuxkit arm64，Alpine 摘要、二进制、原清单及有效清单摘要均在 [idle.json](idle.json)。两组独立临时容器无网络、只读、非特权、无宿主 PID 或文件树访问，仅挂入待测程序和样本清单。外层只改成可调度，直接运行插件，未运行 Agent 或引擎。

| 状态 | 时长 | 进程 RSS 峰值 | 启动至首次采样 CPU 刻度 | 后续最高五分钟增量 | stdout | 退出 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 内层关闭 | 310.54 s | 4.328 MiB | 5 | 0 ticks | 0 B | 0 |
| 内层启用，缺少 Falco，显式降级 | 310.57 s | 4.527 MiB | 9 | 0 ticks | 0 B | 0 |

沿用 [B02](../b02/README.md) 每 5 秒一次、每组 63 点、按实际时长折算单核的口径。这里只测插件增量，逐点检查无子进程。用容器内 PID 1 的 `smaps_rollup` 读 RSS，`stat` 的 utime 与 stime 计量，排除采样进程。100 Hz 下一个刻度约 10 ms，窗口未观察到增加，不能解释为绝对零成本。独立 Linux 容器未覆盖真实 A、B 档、规则、检测开销、误报、现场上报与完整交付。

## 复跑和停用

从仓库根执行。前两条仅读取记录，第三条仅使用测试子进程。计量要求本地 Docker 已有记录中的 Linux arm64 镜像、插件仓检出上述固定版本及 Go 1.27.5。

```sh
python3 -B -m unittest discover -s scripts/e2e/agent-budget -p test_c06_meter.py
go test -count=1 -run '^TestSecuritySensor' ./internal/plugin ./internal/httpreport
go test -race -count=1 -run '^Test(Daemon|B06LocalAuthority)' ./internal/plugin ./internal/httpreport
tmp=$(mktemp -d)
(cd ../manage-plugins/security-sensor && GOWORK=off GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$tmp/sensor" ./cmd/sensor)
python3 -B scripts/e2e/agent-budget/c06_meter.py "$tmp/sensor" internal/testdata/c06/security_sensor.yml
rm "$tmp/sensor"
rmdir "$tmp"
```

计量脚本只移除本次创建的容器和临时清单。停止后确认无进程、无新事件，不改现场引擎和规则。变更帧需先评审标识、权限范围、队列保留、重试、审计和消费方兼容性，再用 `go test -count=1 ./internal/httpreport -run '^TestSecuritySensorFrameReview$' -args -c06.write` 重建。
