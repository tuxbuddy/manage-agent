#!/usr/bin/env python3
"""B02 evidence reader. Never controls the engine or contacts a service."""
import argparse
from collections import defaultdict
import csv
import gzip
import json
from pathlib import Path
from statistics import median

GROUPS = {"collect": ["collect"], "idle": ["idle", "light", "active", "outage", "pressure", "recovery", "resumed", "cooldown"],
          "sensor": ["sensor", "breaker"]}
MIB = 1024**2


def counter(m, name, *labels):
    return sum(v for k, v in m.items() if k.split("{")[0] == name and all(t in k for t in labels))


def gauges(m):
    return {tier: m['telemetry_queue_depth{tier="' + tier + '"}'] for tier in ("metrics", "events", "artifacts")}


def totals(m):
    return dict(overflow=counter(m, "telemetry_dropped_total", 'tier="metrics"', 'reason="queue_overflow"'),
                upload_loss=counter(m, "telemetry_dropped_total", 'tier="metrics"', 'reason="upload_failed"'),
                other_drops=counter(m, "telemetry_dropped_total") - counter(m, "telemetry_dropped_total", 'tier="metrics"'),
                spooled=counter(m, "telemetry_spooled_total"),
                evicted=counter(m, "persistence_evicted_total", 'mechanism="telemetry_spool"'),
                replay_ok=counter(m, "telemetry_replayed_total", 'result="success"'),
                replay_failed=counter(m, "telemetry_replayed_total", 'result="failed"'),
                upload_attempt_errors=counter(m, "telemetry_upload_failures_total"))


def rss(sample):
    return sum(p["rss_bytes"] for p in sample["tree"])


def processes(sample):
    return {(p["pid"], p["started"], p["name"]): p for p in sample["tree"]}


def cpu(first, last):
    return (last["usage_us"] - first["usage_us"]) / (last["t"] - first["t"]) / 10000


def windows(rows):
    """Actual elapsed denominator, 60 nominal five-second intervals."""
    return [(a, b) for a, b in zip(rows, rows[60:]) if 299.5 <= b["t"] - a["t"] <= 300.5]


def empty(row):
    m = row["metrics"]
    return not any(gauges(m).values()) and m["telemetry_spool_items"] == m["telemetry_spool_bytes"] == 0


def drained(rows):
    for i, row in enumerate(rows[:-2]):
        if all(empty(item) for item in rows[i:]):
            return dict(first=round(row["t"] - rows[0]["t"], 3), confirmed=round(rows[i+2]["t"] - rows[0]["t"], 3))
    return None


def process_summary(rows, ticks):
    by_id = defaultdict(list)
    for row in rows:
        for key, proc in processes(row).items():
            by_id[key].append((row["t"], proc))
    result = []
    for (pid, started, name), seq in sorted(by_id.items()):
        first, last = seq[0], seq[-1]
        duration = last[0] - first[0]
        rates = [(b[1]["ticks"] - a[1]["ticks"]) * 100 / (ticks * (b[0] - a[0]))
                 for a, b in zip(seq, seq[60:]) if 299.5 <= b[0] - a[0] <= 300.5]
        result.append(dict(name=name, pid=pid, parent=first[1]["parent"], started=started, samples=len(seq),
                           peak_mib=round(max(p["rss_bytes"] for _, p in seq) / MIB, 3),
                           avg_pct=round((last[1]["ticks"]-first[1]["ticks"]) * 100 / (ticks * duration), 4)
                           if duration else None,
                           max_5m_pct=round(max(rates), 4) if rates else None))
    return result


def describe(rows, tick_rate, previous, init):
    if len(rows) < 2 or any(b["t"] <= a["t"] or b["usage_us"] < a["usage_us"] for a, b in zip(rows, rows[1:])):
        raise ValueError("missing samples or counters reset")
    for row in rows:
        pids = {p["pid"] for p in row["tree"]}
        if init not in pids or not all(p["pid"] == init or p["parent"] in pids for p in row["tree"]):
            raise ValueError("incomplete or mixed process tree")
    first, last = rows[0], rows[-1]
    old, new = totals(previous["metrics"]), totals(last["metrics"])
    changes = {k: new[k] - old[k] for k in new}
    if any(v < 0 for v in changes.values()):
        raise ValueError("counter reset")
    peak = max(map(rss, rows))
    rates = [cpu(a, b) for a, b in windows(rows)]
    return dict(samples=len(rows), duration_s=round(last["t"]-first["t"], 3), cpu_mean_pct=round(cpu(first, last), 4),
                max_5m_pct=round(max(rates), 4) if rates else None, windows=len(rates),
                cpu_pass=max(rates) <= 1 if rates else None,
                rss_peak_mib=round(peak / MIB, 3), rss_pass=peak <= 50*MIB,
                rss_median_mib=round(median(map(rss, rows))/MIB, 3), rss_end_mib=round(rss(last)/MIB, 3),
                cgroup_peak_sample_mib=round(max(s["group_bytes"] for s in rows) / MIB, 3),
                cgroup_lifetime_peak_mib=round(last["group_peak_bytes"]/MIB, 3),
                disk_peak_bytes=max(s["disk_bytes"] for s in rows), disk_allocated_peak=max(s["allocated"] for s in rows),
                queue_peak={t: max(gauges(s["metrics"])[t] for s in rows) for t in gauges(first["metrics"])},
                spool_peak=max(s["metrics"]["telemetry_spool_items"] for s in rows),
                spool_bytes_peak=max(s["metrics"]["telemetry_spool_bytes"] for s in rows),
                backlog_end=sum(gauges(last["metrics"]).values()) + last["metrics"]["telemetry_spool_items"],
                traffic_ok=last["traffic_ok"] - previous["traffic_ok"],
                traffic_failed=last["traffic_failed"] - previous["traffic_failed"], changes=changes,
                http={k: count-previous["http"].get(k, 0) for k, count in last["http"].items()},
                processes=process_summary(rows, tick_rate))


def curve(name, rows):
    for i, row in enumerate(rows):
        queue = gauges(row["metrics"])
        yield [name, round(row["t"] - rows[0]["t"], 3), round(rss(row)/MIB, 3),
               round(row["group_bytes"]/MIB, 3), round(cpu(rows[i-1], row), 4) if i else "",
               round(cpu(rows[i-60], row), 4) if i >= 60 and windows(rows[i-60:i+1]) else "",
               queue["metrics"], queue["events"], queue["artifacts"], row["metrics"]["telemetry_spool_items"],
               row["metrics"]["telemetry_spool_bytes"], row["disk_bytes"], row["allocated"],
               row["traffic_ok"], row["traffic_failed"], *totals(row["metrics"]).values()]


def summary(directory, curve_file=None):
    def read(name):
        return json.loads((directory / (name + ".json")).read_text())
    env = read("environment")
    if env["quick"]:
        raise ValueError("quick run cannot be used for budget decisions")
    cases, phases = {}, {}
    table = [["phase", "offset_s", "rss_mib", "memory_mib", "cpu_interval_pct", "cpu_5m_pct", "metrics",
              "events", "artifacts", "spool_items", "spool_bytes", "disk_bytes", "allocated_bytes", "echo_ok",
              "echo_failed", *totals({})]]
    for case, names in GROUPS.items():
        info = cases[case] = read(case)
        previous = None
        for name in names:
            if env.get("format_version", 1) == 1 and name in ("light", "cooldown"):
                continue
            rows = json.loads(gzip.decompress((directory / (name + ".json.gz")).read_bytes()))
            phases[name] = describe(rows, env["ticks"], previous or rows[0], info["init"])
            previous = rows[-1]
            if name == "recovery":
                phases[name]["drained_s"] = drained(rows)
            table.extend(curve(name, rows))
        if case == "idle":
            final = totals(previous["metrics"])
    if curve_file:
        with curve_file.open("w", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows(table)
    events, metrics = (cases["idle"]["fixture"][k] for k in ("events", "metrics"))
    measured = {t: len(v["missing"]) for t, v in cases["idle"]["fixture"].items()}
    checks = dict(
        isolated=len({x["cgroup"] for x in cases.values()}) == len(cases),
        shutdown=all(x["exit"] == 0 and x["empty"] for x in cases.values()),
        reported=all(x["http"].get("heartbeat_ok", 0) and x["http"].get("plugin_http_ok", 0)
                     and not x["http"].get("upstream_errors") for x in cases.values()),
        collector=all(x["http"].get("os_monitor", 0) > 0 and x["http"].get("sysinfo_collector", 0) > 0
                      for x in cases.values()),
        full_samples=all(p["windows"] and p["samples"] == 63 for name, p in phases.items()
                         if name not in ("resumed", "breaker")),
        relay=phases["idle"]["traffic_ok"] == 0 and phases["active"]["traffic_ok"] > 0
        and phases["resumed"]["traffic_ok"] > 0,
        interruption=phases["outage"]["http"].get("forced_503", 0) > 0,
        pressure=phases["pressure"]["queue_peak"]["events"] == 512
        and phases["pressure"]["queue_peak"]["metrics"] == 256 and phases["pressure"]["spool_peak"] == 64,
        drained=phases["recovery"]["drained_s"] is not None and phases["resumed"]["backlog_end"] == 0,
        replay=final["spooled"] == final["evicted"] + final["replay_ok"],
        sequence=events["generated"] == 704 and metrics["generated"] == 380 and
        all(x["repeated"] == 0 and x["accepted"] + len(x["missing"]) == x["generated"]
            for x in (events, metrics)),
        ingestion=cases["idle"].get("ingest_delta") == dict(accepted=events["accepted"], duplicate=0, stale=0)
        and events["accepted"] > 0,
        events=measured["events"] == final["evicted"] + final["other_drops"],
        sensor_off=not any(x["http"].get(k, 0) for x in cases.values() for k in ("security_sensor", "security-sensor")),
        sensor_breaker=len(cases["sensor"]["sensor_crashes"]) == 5 and cases["sensor"]["sensor_crashes"][-1]["breaker"],
        veto={d["action"] for d in cases["collect"]["denials"] if d["reason"] == "DENIED_BY_LOCAL_POLICY"
              and d["status"] == "failed"} == {"enable", "stop"})
    return dict(checks=checks, phases=phases, cumulative=final, missing_fixture=measured,
                non_fixture_metrics_dropped=final["overflow"] + final["upload_loss"] - measured["metrics"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path)
    ap.add_argument("--curve", type=Path)
    args = ap.parse_args()
    print(json.dumps(summary(args.input, args.curve), indent=2))
