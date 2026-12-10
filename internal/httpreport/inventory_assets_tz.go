package httpreport

// 时区数据库随二进制一起分发：agent 运行在 alpine 基础镜像里，默认没有
// /usr/share/zoneinfo，不嵌入 tzdata 时 time.LoadLocation("Asia/Shanghai") 会失败，
// 「最近登录」只能退回 UTC 并标注时区。嵌入后按宿主 /etc/timezone 就能正确格式化。
import _ "time/tzdata"
