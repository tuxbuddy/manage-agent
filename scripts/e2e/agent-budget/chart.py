#!/usr/bin/env python3
"""Draw the relay case from the raw counters. Offline, deterministic SVG with no external resources."""
import argparse
import gzip
import json
import math
from pathlib import Path
from xml.sax.saxutils import escape

import report

NAMES = {"idle": "空闲", "light": "轻载", "active": "活跃", "outage": "断报",
         "pressure": "满载", "recovery": "恢复", "resumed": "R", "cooldown": "回落"}
INK, MUTED, LINE = "#112942", "#445c70", "#d1dce4"
BLUE, TEAL, ORANGE = "#165baf", "#007d76", "#ad4111"


def draw(directory):
    data = report.summary(directory)
    phases = {k: data["phases"][k] for k in NAMES if k in data["phases"]}
    rows = {k: json.loads(gzip.decompress((directory / (k + ".json.gz")).read_bytes())) for k in phases}
    origin = rows["idle"][0]["t"]
    duration = list(rows.values())[-1][-1]["t"] - origin
    width = 1000
    title = "B02   /   中继负载与断报恢复" if data["checks"]["ingestion"] else "B02   /   入库未核实，保留失败样本"
    result = ['<svg xmlns="http://www.w3.org/2000/svg" width="1160" height="768" viewBox="0 0 1160 768" '
              'role="img" aria-labelledby="title description">',
              f'<title id="title">{title}</title>',
              '<desc id="description">单核 CPU 每五秒、整组 RSS、内存队列和磁盘待补发条数。每段独立计算五分钟窗口。</desc>',
              '<rect width="1160" height="768" fill="white"/>',
              '<g font-family="PingFang SC, Noto Sans CJK SC, Microsoft YaHei, sans-serif">']

    def text(x, y, value, color=MUTED, size=16, anchor="start", bold=400):
        result.append(f'<text x="{x:.1f}" y="{y}" fill="{color}" font-size="{size}" '
                      f'text-anchor="{anchor}" font-weight="{bold}">{escape(str(value))}</text>')

    def x(row):
        return 118 + (row["t"] - origin) * width / duration

    def line(x1, y1, x2, y2, color=LINE, dash="none"):
        result.append(f'<line x1="{x1:.1f}" x2="{x2:.1f}" y1="{y1:.1f}" y2="{y2:.1f}" '
                      f'stroke="{color}" stroke-dasharray="{dash}"/>')

    def plot(which, top, scale, color, measure, limit=0, cpu=False):
        def y(v):
            return top + 98 * (1 - v/scale)
        text(22, top-12, which, INK, 17, bold=600)
        for n in [0, scale/2, scale]:
            line(118, y(n), 1118, y(n))
            text(103, round(y(n))+5, f"{n:g}", size=14, anchor="end")
        if limit:
            line(118, y(limit), 1118, y(limit), ORANGE, "6 4")
        for seq in rows.values():
            pairs = zip(seq, seq[1:]) if cpu else zip(seq, seq)
            path = " ".join(f"{x(b):.1f},{y(measure(a,b)):.1f}" for a, b in pairs)
            result.append(f'<polyline points="{path}" fill="none" stroke="{color}" '
                          'stroke-width="2.1" stroke-linejoin="round"/>')

    text(22, 39, title, INK, 25, bold=650)
    text(1118, 37, "单一 Agent 进程组   /   Linux arm64", anchor="end")
    text(22, 73, "阶段", INK, bold=600)
    text(22, 100, "5 分钟峰值", size=15)
    for i, (name, seq) in enumerate(rows.items()):
        left, right = x(seq[0]), x(seq[-1])
        mid = (left+right)/2
        if i % 2 == 0:
            result.append(f'<rect x="{left:.1f}" y="50" width="{right-left:.1f}" height="635" fill="#f1f6f9"/>')
        line(left, 51, left, 685)
        text(mid, 73, NAMES[name], INK, 17, "middle", 600)
        peak = phases[name]["max_5m_pct"]
        text(mid, 100, "—" if peak is None else f"{peak:.3f}%",
             ORANGE if phases[name]["cpu_pass"] is False else MUTED, 15, "middle")
    cpu_max = max(report.cpu(a, b) for seq in rows.values() for a, b in zip(seq, seq[1:]))
    rss_max = max(report.rss(r)/report.MIB for seq in rows.values() for r in seq)
    plot("单核 CPU（每 5 秒，%）", 145, max(2, math.ceil(cpu_max)), BLUE, report.cpu, 1, True)
    plot("整组 RSS（MiB）", 290, max(60, math.ceil(rss_max/10)*10), TEAL, lambda _, r: report.rss(r)/report.MIB, 50)
    plot("内存队列合计（条）", 435, 800, BLUE, lambda _, r: sum(report.gauges(r["metrics"]).values()))
    plot("落盘待补发（条）", 580, 64, TEAL, lambda _, r: r["metrics"]["telemetry_spool_items"])
    for minute in range(0, int(duration/60)+1, 5):
        xx = 118 + minute*60*width/duration
        line(xx, 685, xx, 691)
        text(xx, 708, minute, anchor="middle", size=14)
    text(1118, 708, "分钟", anchor="end", size=14)
    text(22, 747, "橙色虚线标出 1% 与 50 MiB。CPU 按各阶段内完整五分钟窗口的最大均值判定。R 为中继重启后 60 秒。", size=16)
    return "\n".join(result + ["</g>", "</svg>", ""])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directory", type=Path)
    args = ap.parse_args()
    print(draw(args.directory), end="")
