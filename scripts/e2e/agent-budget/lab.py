#!/usr/bin/env python3
"""Isolated, disposable Linux arm64 lab. Outputs only aggregate data and synthetic IDs."""
import argparse
import contextlib
import gzip
import http.client
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time

from build import ALPINE, local_engine, verify_inputs
from fixture import Echo, Gateway, Observed, RelayTraffic, send_batch
from meter import Meter, get, metrics

BASE = "/opt/manage-agent"
USER = f"{os.getuid()}:{os.getgid()}"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def docker(*args, check=True, timeout=60):
    # Never include output of inspect/logs or request bodies in exceptions.
    r = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"docker {args[0]} failed ({r.returncode})")
    return (r.stdout + r.stderr if args[0] == "logs" else r.stdout).strip()


def wait(label, fn, timeout=60, step=.25):
    limit = time.monotonic() + timeout
    while True:
        try:
            result = fn()
            if result:
                return result
        except (OSError, http.client.HTTPException, ValueError):
            pass
        if time.monotonic() >= limit:
            raise RuntimeError("timeout: " + label)
        time.sleep(step)


def endpoint(stack, bridge, handler):
    server = ThreadingHTTPServer((bridge, 0), handler)
    server.daemon_threads = True
    stack.callback(server.server_close)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    stack.callback(server.shutdown)
    return server


class Control:
    token = None

    def __init__(self, ip, password):
        self.ip = ip
        wait("service", lambda: get(ip, 18080, "/health"), 120)
        self.token = self.api("auth/login", dict(username="admin", password=password))["token"]

    def api(self, path, data=None):
        c = http.client.HTTPConnection(self.ip, 18080, timeout=10)
        try:
            headers = {"Content-Type": "application/json"}
            if self.token:
                headers["Authorization"] = "Bearer " + self.token
            c.request("POST" if data is not None else "GET", "/api/v1/" + path,
                      json.dumps(data).encode() if data is not None else None, headers)
            r = c.getresponse()
            result = json.loads(r.read())
            require(r.status == 200 and result["code"] == 0, f"{path}: HTTP {r.status}, code {result.get('code')}")
            return result.get("data")
        finally:
            c.close()

    def add(self, n, host, mac):
        project = self.api("projects", dict(name=host, en_name=host, organization="lab",
                                            description="isolated acceptance"))["project"]["id"]
        self.api(f"projects/{project}/agents/import", dict(agents=[
            dict(hostname=host, ip=f"192.0.2.{n}", mac=mac, os_name="linux", os_family="linux", arch="arm64")]))
        rows = self.api(f"projects/{project}/instances?page_size=100")["list"]
        aid = next(r["id"] for r in rows if r["mac"].lower() == mac)
        reg = self.api("agent-register-tokens", dict(description=host, ttl_hours=4))
        return project, aid, reg["token_value"]

    def deny(self, project, aid, action):
        task = self.api(f"projects/{project}/ops-tasks", dict(agent_ids=[aid], action="plugin_action",
                        payload=dict(plugin="security-sensor", action=action)))["task"]
        tid = task["id"]

        def result():
            row = self.api(f"ops-tasks/{tid}")["task"]["targets"][0]
            return row if row.get("message") or row["status"] in ("success", "denied", "failed") else None
        row = wait("local denial", result, timeout=35, step=.8)
        denied = "DENIED_BY_LOCAL_POLICY" in row.get("message", "")
        require(denied and row["agent_id"] == aid and row["status"] != "success",
                f"{action} not denied ({row['status']})")
        return dict(action=action, task=tid, target=row["id"], attempt=task.get("attempt_id"),
                    status=row["status"], reason="DENIED_BY_LOCAL_POLICY")


def template(addr, reg):
    return f"""heartbeat_interval_sec: 5
data_dir: {BASE}/data
plugins_conf_dir: {BASE}/plugin-conf
log: {{level: info, output: stdout}}
metrics: {{enabled: true, listen: "0.0.0.0:19714", path: /metrics, host: false}}
persistence:
  telemetry_spool: {{max_entries: 64, max_mb: 16, replay_rate_per_sec: 20}}
policy:
  enable: true
  deny_actions: [plugin_action, command, restart, config_push, config_fetch, upgrade, package_install, run_artifact, file_pull, diagnosis.probe]
control_plane:
  enabled: true
  base_url: http://{addr}
  register_token: "{reg}"
  heartbeat_interval_sec: 5
  apply_repositories: false
  execute_commands: false
  enable_ops: true
  allow_plugin_management: false
  ops_poll_interval_sec: 3
  enable_terminal: false
  state_file: {BASE}/data/http-agent-state.json
"""


def prepare(root, lab, relay, sensor):
    tree = root / "tree"
    shutil.copytree(lab / "pair", tree)
    for d in ("data", "var"):
        (root / d).mkdir()
        (tree / d).mkdir(exist_ok=True)
    conf = tree / "plugin-conf"
    if relay:
        file = conf / "relay.yaml"
        original, _ = file.read_text().split("\nrelay:\n", 1)
        file.write_text(original.replace("enable: false", "enable: true") + """
relay:
  enabled: true
  node_id: /lab
  listen: "0.0.0.0:9443"
  links: [{peer_id: /lab/end, dial: peer}]
  ingress: [{listen: "0.0.0.0:18090", target: /lab/end, service: echo}]
""")
    if sensor:
        file = conf / "security_sensor.yml"
        original = file.read_text()
        require("\n  enabled: false\n" in original and "\nenable: false\n" in original, "sensor defaults changed")
        file.write_text(original.replace("\nenable: false\n", "\nenable: true\n", 1))
    return tree


def phase(meter, phase_name, seconds, interval, output, prime=None):
    print("measure", phase_name, seconds, flush=True)
    started = time.monotonic()
    if prime:
        prime()
    rows = []
    for i in range(seconds // interval + 1):
        time.sleep(max(0, started + interval * i - time.monotonic()))
        rows.append(meter.read())
    with (output / (phase_name + ".json.gz")).open("xb") as f:
        f.write(gzip.compress((json.dumps(rows, separators=(",", ":")) + "\n").encode(), mtime=0))
    return rows


def one_pid(meter, name):
    pids = [p["pid"] for p in meter.tree() if p["name"] == name]
    require(len(pids) <= 1, "multiple daemons")
    return pids[0] if pids else None


def crash(container, meter, name, breaker=False):
    # Only an exact child binary in the lab's own PID namespace. No host signal.
    require(name in ("relay", "security_sensor"), "unexpected child")
    pid = one_pid(meter, name)
    require(pid and pid != meter.init, "lost daemon")
    start = time.monotonic()
    docker("exec", container, "sh", "-ec",
           'p="$(pidof "$1")"; test "$p" -gt 1; '
           'test "$(readlink /proc/$p/exe)" = "/opt/manage-agent/plugins/$1/$1"; kill -KILL "$p"', "sh", name)
    if breaker:
        wait("breaker", lambda: "daemon plugin crashloop detected" in docker("logs", container), timeout=8)
        for _ in range(72):
            require(not one_pid(meter, name), "sensor restarted after breaker")
            time.sleep(.25)
        return dict(pid=pid, breaker=True, absent_sec=round(time.monotonic() - start, 3))
    new = wait("restart " + name, lambda: (p if (p := one_pid(meter, name)) != pid else None),
               timeout=30, step=.05)
    return dict(pid=pid, new_pid=new, restart_sec=round(time.monotonic() - start, 3))


class Lab:
    def __init__(self, stack, work, binaries, output, quick):
        self.path, self.work, self.output, self.quick = binaries, work, output, quick
        self.name = "budget-" + secrets.token_hex(6)
        docker("network", "create", "--internal", "--driver", "bridge", self.name)
        stack.callback(docker, "network", "rm", self.name, check=False)
        self.bridge = docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", self.name)
        self.stack = stack
        password = "Te!9" + secrets.token_hex(12)
        env = dict(CONFIG_PATH="/etc/manage/config.yaml", SERVER_MODE="release",
                   SERVER_HOST="0.0.0.0", SERVER_PORT=18080, MIGRATION_MODE="auto",
                   DB_DRIVER="sqlite", DB_NAME="/data/budget.db", REDIS_ADDR="", LOG_LEVEL="warn",
                   ARTIFACT_ROOT="/data/artifacts", REPOSITORY_PUBLISH_ROOT="/data/publish",
                   AI_ATTACHMENT_DIR="/data/ai-attachments", AI_SERVICE_BASE_URL="",
                   AUTH_JWT_SECRET=secrets.token_hex(36), AGENT_ONETIME_TOKEN_ONLY="true",
                   ADMIN_INITIAL_PASSWORD=password, METRICS_TOKEN=secrets.token_hex(32), GOMAXPROCS="2")
        (work / "env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
        _, ip = self.container(stack, "service", ["--env-file", str(work / "env"), "--tmpfs",
                                 "/data:rw,size=384m,mode=1777", "-v", f"{binaries}/service:/app:ro",
                                 "-v", f"{binaries}/service.yaml:/etc/manage/config.yaml:ro"], ["/app"])
        self.api = Control(ip, password)
        self.meter_token = env["METRICS_TOKEN"]
        self.echo = endpoint(stack, self.bridge, Echo)

    def histogram_counts(self):
        c = http.client.HTTPConnection(self.api.ip, 18080, timeout=10)
        counts = dict(accepted=0, duplicate=0, stale=0)
        try:
            c.request("GET", "/metrics", headers={"Authorization": "Bearer " + self.meter_token})
            response = c.getresponse()
            require(response.status == 200, "no control-plane metrics")
            for line in response.read().decode().splitlines():
                if line.startswith("bpf_telemetry_items_total{") and 'type="histogram"' in line:
                    match = re.search(r'result="([a-z_]+)"', line)
                    require(match is not None, "no result label")
                    key = match[1]
                    counts[key] = counts.get(key, 0) + int(float(line.split()[-1]))
        finally:
            c.close()
        return counts

    def container(self, stack, tag, opts, args):
        name = self.name + "-" + tag
        cid = docker("run", "-d", "--pull=never", "--network", self.name, "--name", name,
                     "--pids-limit", "180", "--memory", "640m", "--cpus", "2",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges", *opts, ALPINE, *args)
        stack.callback(docker, "rm", "-f", cid, check=False)
        ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid)
        require(ip, tag + " failed to start")
        return cid, ip

    def case(self, n, label):
        with contextlib.ExitStack() as stack:
            root = self.work / label
            root.mkdir()
            relay, sensor = n > 1, n == 3
            tree = prepare(root, self.path, relay, sensor)
            mac = f"02:42:ae:12:04:0{n}"
            host = "budget-" + label
            project, aid, reg = self.api.add(n, host, mac)
            seen, traffic = Observed(), RelayTraffic()
            gateway = endpoint(stack, self.bridge, Gateway)
            gateway.backend, gateway.agent, gateway.observed = self.api.ip, None, seen
            (root / "agent.yaml").write_text(template(f"{self.bridge}:{gateway.server_port}", reg))
            cid, ip = self.container(stack, label, ["--user", USER, "--hostname", host,
                "--mac-address", mac, "-w", BASE, "-v", f"{tree}:{BASE}:ro",
                "-v", f"{root}/data:{BASE}/data", "-v", f"{root}/var:{BASE}/var",
                "-v", f"{root}/agent.yaml:/run/agent.yaml:ro"], ["./manage-agent", "-config", "/run/agent.yaml"])
            gateway.agent = ip
            init = int(docker("inspect", "-f", "{{.State.Pid}}", cid))
            meter = Meter(init, cid, ip, root, seen, traffic)
            wait("agent metrics", lambda: metrics(ip))
            wait("registration + heartbeat", lambda: seen.snapshot().get("heartbeat_ok"))
            wait("plugin HTTP", lambda: seen.snapshot().get("plugin_http_ok"))
            if relay:
                (root / "peer").write_text(f"""enabled: true
node_id: /lab/end
links: [{{peer_id: /lab, addr: "{ip}:9443", dial: self}}]
expose: [{{name: echo, addr: "{self.bridge}:{self.echo.server_port}", allow_from: [/lab]}}]
""")
                self.container(stack, label + "-peer", ["--user", USER, "-v",
                    f"{tree}/plugins/relay/relay:/relay:ro", "-v", f"{root}/peer:/peer:ro"],
                    ["/relay", "-config", "/peer"])
                wait("relay echo", lambda: RelayTraffic.request(ip) or True, timeout=35)
                t = threading.Thread(target=traffic.run, args=(ip,), daemon=True)
                t.start()
                stack.callback(t.join, 4)
                stack.callback(traffic.done.set)
            require(bool(one_pid(meter, "relay")) == relay, "relay state")
            require(bool(one_pid(meter, "security_sensor")) == sensor, "sensor state")
            result = dict(project=project, agent=aid, init=init, cgroup=cid[:12])
            sec, interval = (8, 1) if self.quick else (310, 5)

            def run(stage, duration=sec, prime=None):
                return phase(meter, stage, duration, interval, self.output, prime)

            run(label)
            if n == 1:
                result["denials"] = [self.api.deny(project, aid, action) for action in ("enable", "stop")]
                require(not one_pid(meter, "security_sensor"), "sensor started despite denial")
            elif n == 2:
                traffic.period = .5
                traffic.active = True
                run("light")
                traffic.period = .1
                run("active")
                require(traffic.ok > 0, "no relay traffic")
                sock = root / "var/chan.sock"
                baseline = self.histogram_counts()
                seen.fail = True
                run("outage", prime=lambda: send_batch(sock, 24, 0, seen))
                run("pressure", prime=lambda: send_batch(sock, 680, 380, seen))
                seen.fail = False
                run("recovery", 45 if self.quick else sec)
                before = time.monotonic()
                result["relay_restart"] = crash(cid, meter, "relay")
                wait("echo after restart", lambda: RelayTraffic.request(ip) or True, 40)
                result["relay_restart"]["echo_sec"] = round(time.monotonic() - before, 3)
                run("resumed", 8 if self.quick else 60)
                traffic.active = False
                run("cooldown")
                result["fixture"] = seen.summary()
                after = self.histogram_counts()
                result["ingest_delta"] = {k: v - baseline.get(k, 0) for k, v in after.items()}
                outcomes = seen.snapshot()
                print("control counts", result["ingest_delta"], outcomes, flush=True)
                if self.quick:
                    # 429 is an observed outcome of replay under the stock agent rate limit.
                    # Keep it in the failure totals. Reject any unrelated harness/ingestion error.
                    require(outcomes.get("upstream_errors", 0) == outcomes.get("status_429", 0)
                            and not outcomes.get("bad_observed_at"), "unexpected upstream response")
                    accepted = result["fixture"]["events"]["accepted"]
                    require(accepted > 0 and result["ingest_delta"] == dict(accepted=accepted, duplicate=0, stale=0),
                            "candidate did not ingest the fixture")
            else:
                result["inner_disabled_log"] = "security_sensor.enabled=false" in docker("logs", cid)
                result["sensor_crashes"] = [crash(cid, meter, "security_sensor", i == 4) for i in range(5)]
                run("breaker", 5 if self.quick else 30)
            result.update(http=seen.snapshot(), ok=traffic.ok, failed=traffic.failed)
            traffic.done.set()
            docker("stop", "-t", "30", cid, timeout=38)
            result["exit"] = int(docker("inspect", "-f", "{{.State.ExitCode}}", cid))
            result["empty"] = not meter.group.exists() or not (meter.group / "cgroup.procs").read_text().strip()
            (self.output / (label + ".json")).write_text(json.dumps(result, indent=2) + "\n")
            print(label, result["http"], "exit", result["exit"], "empty", result["empty"], flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("build", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    os.umask(0o077)
    require(os.uname().sysname == "Linux" and os.uname().machine == "aarch64", "requires Linux arm64")
    require(os.getuid() != 0, "use a non-root user with a local Docker daemon")
    local_engine()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    build = args.build.resolve()
    meta = json.loads((build / "build.json").read_text())
    verify_inputs(build, meta)
    meta.update(format_version=2, quick=args.quick, arch=os.uname().machine, kernel=os.uname().release,
                cores=os.cpu_count(), ticks=os.sysconf("SC_CLK_TCK"), page_size=os.sysconf("SC_PAGE_SIZE"),
                mem_kib=int(Path("/proc/meminfo").read_text().split()[1]),
                docker=docker("version", "-f", "{{.Server.Version}}"), utc=time.strftime("%FT%TZ", time.gmtime()))
    (out / "environment.json").write_text(json.dumps(meta, indent=2) + "\n")
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        lab = Lab(stack, Path(tmp), build, out, args.quick)
        for n, name in enumerate(("collect", "idle", "sensor"), 1):
            print("starting", name, flush=True)
            lab.case(n, name)


if __name__ == "__main__":
    main()
