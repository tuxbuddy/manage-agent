"""Measure only the two idle states of a pinned security-sensor in disposable containers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from build import local_engine

IMAGE = "sha256:e9828e4aeabb69c33cfc1dca9622e8996b9a3de0d7d31d7914d9e6637ad2e549"
SENSOR = "62d5557efd1d9182088230e2574a0fd349c33b25ce4d438b8544f90b10bdc3a8"
CONFIG = "1864e5de6501fe03e3128861dc82ef7c89ad9fac5bd566f308ad9411b19a4670"
# Observe PID 1 in the disposable container only. Do not count the observer's own ticks.
SAMPLE = r"""
set -eu
printf '%s %s %s\n' "$(getconf CLK_TCK)" "$(getconf PAGESIZE)" "$(uname -r)"
i=0
while [ "$i" -le 62 ]; do
    if [ "$i" -gt 0 ]; then sleep 5; fi
    for f in /proc/1/task/*/children; do
        test -z "$(cat "$f")" || exit 3
    done
    read -r t rest < /proc/uptime
    rss=$(awk '/^Rss:/ {print $2}' /proc/1/smaps_rollup)
    printf '%s %s %s\n' "$t" "$rss" "$(cat /proc/1/stat)"
    i=$((i+1))
done
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def docker(*args, timeout=25):
    return subprocess.check_output(["docker", *args], text=True, timeout=timeout).strip()


def point(line):
    uptime, rss, pid, name, *rest = line.split()
    if pid != "1" or name != "(sensor)" or len(rest) < 22 or int(rss) <= 0:
        raise ValueError("invalid sensor accounting sample")
    # After pid and comm, fields 14/15 are utime/stime; 22 is the process start.
    return float(uptime), int(rest[11]) + int(rest[12]), int(rss) * 1024, int(rest[19])


def measure(binary, original, mode):
    config = original.replace(b"\nenable: false\n", b"\nenable: true\n", 1)
    if mode == "degraded":
        config = config.replace(b"\n  enabled: false\n", b"\n  enabled: true\n", 1)
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        for name, data, perm in [("sensor", binary, 0o555), ("config", config, 0o444)]:
            (tmp / name).write_bytes(data)
            (tmp / name).chmod(perm)
        cid = docker("run", "-d", "--pull=never", "--network=none", "--read-only", "--user=65534:65534",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=64m", "--pids-limit=32",
                     "-v", f"{tmp}/sensor:/sensor:ro", "-v", f"{tmp}/config:/config:ro",
                     "-e", "MANAGE_PLUGIN_CONFIG=/config", "--entrypoint=/sensor", IMAGE)
        try:
            raw = docker("exec", cid, "/bin/sh", "-c", SAMPLE, timeout=400).splitlines()
            hz, page, release = raw[0].split()
            points = [point(line) for line in raw[1:]]
            if len(points) != 63 or len({p[3] for p in points}) != 1:
                raise RuntimeError("unexpected process lifetime")
            if points[0][3] <= 0 or any(b[1] < a[1] for a, b in zip(points, points[1:])):
                raise RuntimeError("unexpected process counters")
            docker("stop", "--time=8", cid)
            code = int(docker("wait", cid))
            logs = subprocess.run(["docker", "logs", cid], check=True, capture_output=True, timeout=15)
            marker = "enabled=false" if mode == "disabled" else "tier=none"
            if code or logs.stdout or marker not in logs.stderr.decode() or b" started" in logs.stderr:
                raise RuntimeError("unexpected output or shutdown")
            series = [[round(t - points[0][0], 2), ticks - points[0][1], rss]
                      for t, ticks, rss, _ in points]
            spans = [(b[1] - a[1]) * 100 / int(hz) / (b[0] - a[0])
                     for a, b in zip(series, series[60:]) if b[0] - a[0] >= 300]
            if not spans:
                raise ValueError("incomplete 300s observation")
            return dict(mode=mode, effective_manifest=sha(config), release=release, platform="linux/arm64",
                        exit=code, stdout_bytes=len(logs.stdout), diagnostic=logs.stderr.decode().splitlines(),
                        hz=int(hz), initial_ticks=points[0][1], page_size=int(page),
                        peak_rss_bytes=max(p[2] for p in series),
                        max_5min_core_percent=round(max(spans), 5), series=series)
        finally:
            docker("rm", "-f", cid)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    local_engine()
    b, c = args.binary.read_bytes(), args.manifest.read_bytes()
    if sha(b) != SENSOR or sha(c) != CONFIG:
        raise SystemExit("requires pinned binary and manifest")
    info = json.loads(docker("image", "inspect", IMAGE))[0]
    if info["Id"] != IMAGE or info["Architecture"] != "arm64" or info["Os"] != "linux":
        raise SystemExit("unexpected image")
    with ThreadPoolExecutor(2) as pool:
        data = list(pool.map(lambda mode: measure(b, c, mode), ("disabled", "degraded")))
    print(json.dumps(dict(image=IMAGE, sensor=SENSOR, manifest=CONFIG,
                          columns=["elapsed_s", "cpu_ticks", "rss_bytes"], states=data),
                     indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
