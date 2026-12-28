#!/usr/bin/env python3
"""B02 evidence reader. Never controls the engine or contacts a service."""
import argparse
from collections import defaultdict
import csv
import gzip
import json
import math
from pathlib import Path
from statistics import median

GROUPS = {"collect": ["collect"], "idle": ["idle", "light", "active", "outage", "pressure", "recovery", "resumed", "cooldown"],
          "sensor": ["sensor", "breaker"]}
MIB = 1024**2
HTTP_KEYS = ("heartbeat_ok", "plugin_http_ok", "forced_503", "upstream_errors", "status_429",
             "limited_events", "limited_metrics", "limited_plugin", "limited_heartbeat", "limited_other")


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


def validate(rows, previous, init):
    """Fail closed for samples that cannot be attributed to a single agent."""
    if len(rows) < 2:
        raise ValueError("missing samples")
    prev = previous
    last_ticks = {}
    root = None
    for row in rows:
        if not math.isfinite(row["t"]) or row["usage_us"] < 0:
            raise ValueError("invalid timestamp or CPU counter")
        if prev is not None:
            if row["t"] <= prev["t"] or row["usage_us"] < prev["usage_us"]:
                raise ValueError("non-monotonic samples or CPU counter reset")
            for key in ("traffic_ok", "traffic_failed"):
                if row[key] < prev[key]:
                    raise ValueError("traffic counter reset")
            for k, v in prev["metrics"].items():
                if k.split("{")[0].endswith("_total") and row["metrics"].get(k, 0) < v:
                    raise ValueError("telemetry counter reset")
            if any(row["http"].get(k, 0) < v for k, v in prev["http"].items()):
                raise ValueError("HTTP counter reset")
        tree = {p["pid"]: p for p in row["tree"]}
        if (len(tree) != len(row["tree"]) or init not in tree or tree[init]["name"] != "manage-agent"
                or tree[init]["parent"] in tree):
            raise ValueError("missing, duplicate or mixed root")
        if root is not None and root != tree[init]["started"]:
            raise ValueError("init PID reused")
        root = tree[init]["started"]
        for pid, p in tree.items():
            seen = set()
            while pid != init:
                if pid not in tree or pid in seen:
                    raise ValueError("incomplete or cyclic process tree")
                seen.add(pid)
                pid = tree[pid]["parent"]
            key = (p["pid"], p["started"], p["name"])
            if p["ticks"] < last_ticks.get(key, 0) or p["rss_bytes"] < 0:
                raise ValueError("invalid process counters")
            last_ticks[key] = p["ticks"]
        if any(v < 0 for v in row["metrics"].values()):
            raise ValueError("negative telemetry")
        prev = row


def sequence_ok(item, expected):
    missing = item["missing"]
    return (item["generated"] == expected and item["repeated"] == 0
            and item["accepted"] + len(missing) == expected
            and len(set(missing)) == len(missing) and all(1 <= n <= expected for n in missing))


def stable(rows, match):
    """Require three consecutive matching samples and no later reversal in the phase."""
    i = len(rows)
    while i and match(rows[i - 1]):
        i -= 1
    if len(rows) - i < 3:
        return None
    return dict(first=round(rows[i]["t"] - rows[0]["t"], 3), confirmed=round(rows[i+2]["t"] - rows[0]["t"], 3))


def drained(rows):
    return stable(rows, empty)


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
    validate(rows, previous, init)
    previous = previous or rows[0]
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
        yield [name, round(row["t"] - rows[0]["t"], 3), row["t"], round(rss(row)/MIB, 3),
               round(row["group_bytes"]/MIB, 3), round(cpu(rows[i-1], row), 4) if i else "",
               round(cpu(rows[i-60], row), 4) if i >= 60 and windows(rows[i-60:i+1]) else "",
               queue["metrics"], queue["events"], queue["artifacts"], row["metrics"]["telemetry_spool_items"],
               row["metrics"]["telemetry_spool_bytes"], row["disk_bytes"], row["allocated"],
               row["traffic_ok"], row["traffic_failed"], *totals(row["metrics"]).values(),
               *[row["http"].get(k, 0) for k in HTTP_KEYS]]


def summary(directory, curve_file=None):
    def read(name):
        return json.loads((directory / (name + ".json")).read_text())
    env = read("environment")
    version = env.get("format_version", 1)
    if version not in (1, 2) or env["ticks"] <= 0 or env["arch"] != "aarch64":
        raise ValueError("unknown evidence format or sampling environment")
    if env["quick"]:
        raise ValueError("quick run cannot be used for budget decisions")
    cases, phases, groups = {}, {}, {}
    table = [["phase", "offset_s", "case_s", "rss_mib", "memory_mib", "cpu_interval_pct", "cpu_5m_pct", "metrics",
              "events", "artifacts", "spool_items", "spool_bytes", "disk_bytes", "allocated_bytes", "echo_ok",
              "echo_failed", *totals({}), *HTTP_KEYS]]
    for case, names in GROUPS.items():
        info = cases[case] = read(case)
        previous = None
        group = groups[case] = []
        for name in names:
            if version == 1 and name in ("light", "cooldown"):
                continue
            rows = json.loads(gzip.decompress((directory / (name + ".json.gz")).read_bytes()))
            phases[name] = describe(rows, env["ticks"], previous, info["init"])
            phases[name]["start_s"] = rows[0]["t"]
            group.extend(rows)
            previous = rows[-1]
            if name == "recovery":
                phases[name]["drained_s"] = drained(rows)
            if name == "idle":
                idle_max = max(map(rss, rows))
            if name == "cooldown":
                phases[name]["back_to_idle_rss_s"] = stable(rows, lambda s: rss(s) <= idle_max)
                phases[name]["back_to_budget_rss_s"] = stable(rows, lambda s: rss(s) <= 50*MIB)
            table.extend(curve(name, rows))
        validate(group, None, info["init"])
        if case == "idle":
            final = totals(previous["metrics"])
    if curve_file:
        with curve_file.open("w", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows(table)
    events, metrics = (cases["idle"]["fixture"][k] for k in ("events", "metrics"))
    measured = {t: len(v["missing"]) for t, v in cases["idle"]["fixture"].items()}
    http = cases["idle"]["http"]
    restart = cases["idle"]["relay_restart"]
    crashes = cases["sensor"]["sensor_crashes"]
    other_metrics = final["overflow"] + final["upload_loss"] - measured["metrics"]
    checks = dict(
        isolated=len({x["cgroup"] for x in cases.values()}) == len(cases),
        shutdown=all(x["exit"] == 0 and x["empty"] for x in cases.values()),
        reported=all(x["http"].get("heartbeat_ok", 0) > 0 and x["http"].get("plugin_http_ok", 0) > 0
                     for x in cases.values()),
        collector=all(x["http"].get("os_monitor", 0) > 0 and x["http"].get("sysinfo_collector", 0) > 0
                      for x in cases.values()),
        identified=all(
            all(sum(p["name"] == name for p in row["tree"]) == 1 for name in needed for row in groups[case])
            for case, needed in (("collect", ["os_monitor"]), ("idle", ["os_monitor", "relay"]),
                                 ("sensor", ["os_monitor", "relay"]))),
        full_samples=all(p["samples"] == {"resumed": 13, "breaker": 7}.get(name, 63)
                         and (p["windows"] > 0 or name in ("resumed", "breaker")) for name, p in phases.items()),
        rate_accounted=all(x["http"].get("upstream_errors", 0) == x["http"].get("status_429", 0)
                           == sum(x["http"].get(k, 0) for k in HTTP_KEYS if k.startswith("limited_"))
                           for x in cases.values()),
        attempts=final["upload_attempt_errors"] + final["replay_failed"] == http.get("forced_503", 0)
        + sum(http.get("limited_" + kind, 0) for kind in ("events", "metrics", "plugin")),
        acknowledged=http.get("plugin_http_ok", 0) == events["accepted"] + metrics["accepted"]
        + http.get("os_monitor", 0) + http.get("sysinfo_collector", 0),
        relay=phases["idle"]["traffic_ok"] == 0 and phases["active"]["traffic_ok"] > 0
        and phases["resumed"]["traffic_ok"] > 0 and restart["pid"] != restart["new_pid"]
        and 0 < restart["restart_sec"] <= restart["echo_sec"]
        and (version == 1 or phases["light"]["traffic_ok"] > 0),
        interruption=all(phases[name]["http"].get("forced_503", 0) > 0 and
                         phases[name]["http"].get("heartbeat_ok", 0) > 0 and
                         phases[name]["http"].get("plugin_http_ok", 0) == 0 for name in ("outage", "pressure")),
        pressure=phases["pressure"]["queue_peak"]["events"] == 512
        and phases["pressure"]["queue_peak"]["metrics"] == 256 and phases["pressure"]["spool_peak"] == 64,
        drained=phases["recovery"]["drained_s"] is not None and phases["resumed"]["backlog_end"] == 0
        and empty(groups["idle"][-1]),
        replay=final["spooled"] == final["evicted"] + final["replay_ok"],
        sequence=sequence_ok(events, 704) and sequence_ok(metrics, 380),
        metrics=metrics["accepted"] > 0 and other_metrics >= 0,
        ingestion=cases["idle"].get("ingest_delta") == dict(accepted=events["accepted"], duplicate=0, stale=0)
        and events["accepted"] > 0,
        events=measured["events"] == final["evicted"] + final["other_drops"],
        sensor_off=not any(x["http"].get(k, 0) for x in cases.values() for k in ("security_sensor", "security-sensor")),
        sensor_process=all(not any(p["name"] == "security_sensor" for p in r["tree"])
                           for case in ("collect", "idle") for r in groups[case])
        and any(p["name"] == "security_sensor" and p["samples"] == phases["sensor"]["samples"]
                for p in phases["sensor"]["processes"]),
        sensor_breaker=len(crashes) == 5 and crashes[-1].get("breaker", False) and crashes[-1]["absent_sec"] >= 18
        and all(a["new_pid"] == b["pid"] and 0 < a["restart_sec"] for a, b in zip(crashes, crashes[1:]))
        and not any(p["name"] == "security_sensor" for p in phases["breaker"]["processes"]),
        veto={d["action"] for d in cases["collect"]["denials"] if d["reason"] == "DENIED_BY_LOCAL_POLICY"
              and d["status"] == "failed"} == {"enable", "stop"})
    return dict(checks=checks, phases=phases, cumulative=final, missing_fixture=measured,
                no_upstream_errors=not any(x["http"].get("upstream_errors") for x in cases.values()),
                non_fixture_metrics_dropped=other_metrics, http=http,
                over_cpu=[k for k, p in phases.items() if p["cpu_pass"] is False],
                over_rss=[k for k, p in phases.items() if p["rss_pass"] is False],
                no_5m_window=[k for k, p in phases.items() if p["cpu_pass"] is None])


def failures(result):
    """Which evidence checks failed? Resource limits and actual losses are separate outcomes."""
    return [key for key, ok in result["checks"].items() if not ok]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path)
    ap.add_argument("--curve", type=Path)
    ap.add_argument("--verify", action="store_true",
                    help="require complete, reconciled measurements, not CPU/RSS compliance or lossless traffic")
    args = ap.parse_args()
    result = summary(args.input, args.curve)
    print(json.dumps(result, indent=2))
    if args.verify and failures(result):
        raise SystemExit("failed evidence checks: " + ", ".join(failures(result)))
