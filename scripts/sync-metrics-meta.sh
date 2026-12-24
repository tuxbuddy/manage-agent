#!/usr/bin/env bash
# sync-metrics-meta.sh — 把 docs/metrics-help.csv 指标字典转换为控制面 meta 回填载荷（JSONL）。
#
# 用法：
#   scripts/sync-metrics-meta.sh [csv路径] > /tmp/metrics-meta.jsonl
#   （缺省 csv 路径 = ../manage-plugins/docs/metrics-help.csv；指标字典已随插件
#    迁到独立插件仓，可用 PLUGINS_DIR 指到本地插件仓检出）
#
# 输出：每行一个 JSON 对象
#   {"method":"PUT","path":"/api/v1/metrics/meta/<metric>","body":{...}}
# body 字段与 manage-service PUT /api/v1/metrics/meta/:metric 请求体逐字段对应
# （plugin_name/group_name/group_ch_name/metrics_ch_name/unit/description）。
#
# 消费方式（运维侧自行执行，本脚本不发请求、不持凭据）：
#   while IFS= read -r line; do
#     curl -sS -X PUT "$CONSOLE/api/v1/metrics/meta/x" ... # 按 line 的 method/path/body 组装
#   done < /tmp/metrics-meta.jsonl
#
# 重复 metric 行直接报错退出（字典去重由 CI 的字典漂移门兜底，这里双保险）。
set -euo pipefail

csv="${1:-${PLUGINS_DIR:-../manage-plugins}/docs/metrics-help.csv}"
[ -f "$csv" ] || { echo "csv not found: $csv" >&2; exit 1; }

python3 - "$csv" <<'PY'
import csv
import json
import sys

path = sys.argv[1]
with open(path, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    required = {"metric", "group_name", "group_ch_name", "name_zh", "unit", "description_zh"}
    missing = required.difference(reader.fieldnames or [])
    if missing:
        sys.exit(f"csv missing columns: {sorted(missing)}")
    rows = list(reader)

seen = set()
for r in rows:
    metric = (r.get("metric") or "").strip()
    if not metric:
        continue
    if metric in seen:
        sys.exit(f"duplicate metric row: {metric}")
    seen.add(metric)
    group = (r.get("group_name") or "").strip()
    body = {
        "plugin_name": group,
        "group_name": group,
        "group_ch_name": (r.get("group_ch_name") or "").strip(),
        "metrics_ch_name": (r.get("name_zh") or "").strip(),
        "unit": (r.get("unit") or "").strip(),
        "description": (r.get("description_zh") or "").strip(),
    }
    print(json.dumps(
        {"method": "PUT", "path": f"/api/v1/metrics/meta/{metric}", "body": body},
        ensure_ascii=False,
    ))

print(f"synced {len(seen)} metric meta payloads from {path}", file=sys.stderr)
PY
