# testdata 劣化样本来源（provenance）

**诚实声明：本目录全部样本为「按真实工具/内核输出版式合成」（synthesized-from-real-formats），
非真机抓取（not captured）**——本仓库开发环境为 macOS，无 smartctl/EDAC/hwmon/kmsg 真机
数据可采。合成依据与数值出处如下，任何消费方不得把它们当作某台真实机器的存档。

| 文件 | 形态 | 合成依据 | 数值出处 |
| --- | --- | --- | --- |
| `smartctl_ata_degraded.out` | `smartctl -A`（ATA 属性表） | smartctl 7.x 真实输出版式（属性行与 `smart.go` 的 `ataAttrRe` 逐列一致） | 量级取 manage-agent#44 真实故障案例（外置 SSD 分散坏区）：重分配 103 / 待处理 8 / 不可修复 2 |
| `smartctl_nvme_degraded.out` | `smartctl -a`（NVMe 段） | smartctl 7.x NVMe 输出版式（`Critical Warning` / `Percentage Used` / `Media and Data Integrity Errors` 冒号行） | 寿命 91%、介质错误 17（#44 案例量级） |
| `nvme_smart_log_degraded.out` | `nvme smart-log`（nvme-cli） | nvme-cli 真实输出版式（`key : value` 行） | 与上者同批（同一块盘的另一工具链视角） |
| `smartctl_usb_bridge_unavailable.out` | `smartctl -A` 打开设备失败 | USB 桥接盘 SMART 不可达的真实报文形态（#44：桥接盘 SMART 不可达，kmsg 为唯一内核侧证据源） | `Unknown USB bridge [0x13fe:0x1608]`（Realtek 主流桥接 ID） |
| `kmsg_io_error.txt` | `/dev/kmsg` 记录（`prio,seq,ts,flags;text`） | 内核 kmsg 记录版式；含 4 条 `blk_update_request: I/O error` + 1 条 `Buffer I/O error`，并混入 EXT4/USB 非目标行验证过滤 | 坏区聚集在固定 LBA（262144/262272/262400）复现 #44「同一区段反复出错」特征 |
| `edac/` | EDAC sysfs 树 | 内核 `Documentation/edac.txt` 的 sysfs 形态（`mc*/{ce_count,ue_count}` + `mc*/dimm*/label`） | 合成读数（mc0: ce=12/ue=1） |
| `hwmon/`、`hwmon-crit/`、`hwmon-plat/` | hwmon class 树 | 内核 hwmon sysfs 形态（`name`/`temp*_input`/`temp*_label`/`temp*_max`/`in*_input`/`fan*_input` + `device` 符号链接） | coretemp/nvme/nct6798 常见芯片形态；越界样本 95℃/101℃ 用于阈值风险用例 |

被测试引用：`smart_test.go`/`kmsg_test.go`/`edac_test.go`/`hwmon_test.go`（解析与采集），
`e2e_test.go`（注入劣化样本 → 产出预警证据 → 下游按 resource_id 查回的端到端命中）。
