"""Read only the managed agent's cgroup v2, processes, own disk and metrics."""
import http.client
import os
from pathlib import Path
import re
import time


def get(ip, port, path):
    c = http.client.HTTPConnection(ip, port, timeout=3)
    try:
        c.request("GET", path)
        resp = c.getresponse()
        if resp.status != 200:
            raise ValueError(f"{path} returned {resp.status}")
        return resp.read()
    finally:
        c.close()


def proc_stat(pid):
    try:
        s = Path(f"/proc/{pid}/stat").read_text()
        a = s[s.rindex(")") + 2:].split()
        return dict(pid=pid, name=s[s.index("(") + 1:s.rindex(")")], parent=int(a[1]),
                    started=int(a[19]), ticks=int(a[11]) + int(a[12]),
                    rss_bytes=int(a[21]) * os.sysconf("SC_PAGE_SIZE"))
    except ProcessLookupError:
        return None
    except FileNotFoundError:
        return None


def metrics(ip):
    out = {}
    for line in get(ip, 19714, "/metrics").decode().splitlines():
        if re.match(r"manage_agent_(?:telemetry_(?:spool|dropped|replayed|queue|upload_failures)|persistence_evicted)", line):
            key, value = line.split()
            out[key.split("manage_agent_", 1)[1]] = int(float(value))
    if "telemetry_spool_items" not in out:
        raise ValueError("missing agent telemetry")
    return out


class Meter:
    def __init__(self, init, full_id, ip, root, observer, traffic):
        rel = Path(f"/proc/{init}/cgroup").read_text().strip()
        if not (rel.startswith("0::/") and re.fullmatch("[0-9a-f]{64}", full_id) and full_id in rel):
            raise RuntimeError("cannot identify private v2 cgroup")
        self.group = Path("/sys/fs/cgroup") / rel[4:]
        self.init, self.ip, self.root = init, ip, root
        self.observer, self.traffic = observer, traffic
        self.zero = time.monotonic()

    def tree(self):
        pids = sorted(map(int, (self.group / "cgroup.procs").read_text().split()))
        rows = [r for r in map(proc_stat, pids) if r]
        if self.init not in [r["pid"] for r in rows]:
            raise ValueError("agent stopped")
        return rows

    def read(self):
        m = metrics(self.ip)
        now = time.monotonic()
        cpu = dict(line.split() for line in (self.group / "cpu.stat").read_text().splitlines())
        mem = int((self.group / "memory.current").read_text())
        peak = int((self.group / "memory.peak").read_text())
        tree = self.tree()
        logical = allocated = 0
        for dirname in ("data", "var"):
            for p in (self.root / dirname).rglob("*"):
                try:
                    if p.is_file() and not p.is_symlink():
                        st = p.stat()
                        logical += st.st_size
                        allocated += st.st_blocks * 512
                except FileNotFoundError:
                    pass
        return dict(t=round(now - self.zero, 5), usage_us=int(cpu["usage_usec"]), group_bytes=mem,
                    group_peak_bytes=peak, tree=tree, disk_bytes=logical, allocated=allocated,
                    metrics=m, traffic_ok=self.traffic.ok, traffic_failed=self.traffic.failed,
                    http=self.observer.snapshot())
