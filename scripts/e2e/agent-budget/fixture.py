"""Synthetic SDK v1 fixture and isolated HTTP/relay endpoints for the agent lab."""
import collections
import datetime
import hashlib
import http.client
import json
from http.server import BaseHTTPRequestHandler
import socket
import struct
import threading
import time
import zlib


def field(n, raw):
    size = len(raw)
    head = bytearray([n * 8 + 2])
    while size >= 128:
        head.append(size % 128 + 128)
        size //= 128
    return bytes(head) + bytes([size]) + raw


def payload(tier, seq):
    # Same PluginData fields as the SDK. Only a synthetic scalar or histogram.
    if tier == "events":
        body = json.dumps(dict(schema="bpf-event/v1", kind="blockio.latency",
                               observed_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                               unit="microseconds", resource_id=f"fixture-{seq}",
                               buckets=[dict(le=10, count=1), dict(le=50, count=2)],
                               labels=dict(comm="fixture"))).encode()
        dtype = 41
    else:
        metric = field(1, b"sequence") + b"\x41" + struct.pack("<d", seq)
        group = field(1, b"fixture") + field(10, metric)
        body = b"\x09" + struct.pack("<Q", time.time_ns()) + field(10, group)
        dtype = 1
    data = field(1, b"budget_fixture") + field(2, b"1.0.0") + bytes([80, dtype]) + field(11, body)
    return zlib.compress(data)


def frame(plugin, data):
    return struct.pack(">64sI", plugin, len(data)) + data


def send_batch(path, events, metrics, observed):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(15)
        client.connect(str(path))
        marker = b"__sdk_handshake__"
        client.sendall(frame(marker, b'{"plugin":"budget_fixture","sdk_version":1}'))
        name, size = struct.unpack(">64sI", client.recv(68, socket.MSG_WAITALL))
        if name.rstrip(b"\x00") != marker or size > 4096 or not json.loads(client.recv(size, socket.MSG_WAITALL))["ok"]:
            raise RuntimeError("SDK negotiation failed")
        for tier, n in (("events", events), ("metrics", metrics)):
            for _ in range(n):
                observed.sent[tier] += 1
                seq = observed.sent[tier]
                blob = payload(tier, seq)
                observed.frames[hashlib.sha256(blob).digest()] = (tier, seq)
                client.sendall(frame(b"budget_fixture", blob))


class RelayTraffic:
    # Only a fixed HTTP response can be reached on the lab bridge.
    active = False
    ok = failed = 0

    def __init__(self):
        self.done = threading.Event()
        self.period = .1

    @staticmethod
    def request(ip):
        c = http.client.HTTPConnection(ip, 18090, timeout=2)
        try:
            c.request("GET", "/echo")
            r = c.getresponse()
            if r.status != 200 or r.read() != ECHO:
                raise ValueError("echo mismatch")
        finally:
            c.close()

    def run(self, ip):
        while not self.done.is_set():
            started = time.monotonic()
            if self.active:
                try:
                    self.request(ip)
                    self.ok += 1
                except (OSError, http.client.HTTPException, ValueError):
                    self.failed += 1
            self.done.wait(max(.01, self.period - (time.monotonic() - started)))


ECHO = b"e" * 16384


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/echo":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(ECHO)))
        self.end_headers()
        self.wfile.write(ECHO)

    def log_message(self, *args):
        pass


class Observed:
    def __init__(self):
        self.fail = False
        self.frames = {}
        self.sent = collections.Counter()
        self.accepted = collections.Counter()
        self.stats = collections.Counter()
        self.lock = threading.Lock()

    def snapshot(self):
        with self.lock:
            return dict(self.stats)

    def summary(self):
        with self.lock:
            return {tier: dict(generated=n, accepted=sum(1 for (t, _) in self.accepted if t == tier),
                               repeated=sum(v - 1 for (t, _), v in self.accepted.items() if t == tier),
                               missing=[i for i in range(1, n + 1) if (tier, i) not in self.accepted])
                    for tier, n in self.sent.items()}


class Gateway(BaseHTTPRequestHandler):
    """Only proxy this lab's agent HTTP API. Do not log bodies, tokens or request headers."""
    def log_message(self, *args):
        pass

    def forward(self):
        if not self.path.startswith("/api/v1/agents/") or self.client_address[0] != self.server.agent:
            self.send_error(403)
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        seen = self.server.observed
        upload = self.path.endswith("/plugin-data")
        if upload and seen.fail:
            with seen.lock:
                seen.stats["forced_503"] += 1
            self.send_error(503, "controlled interruption")
            return
        c = http.client.HTTPConnection(self.server.backend, 18080, timeout=15)
        try:
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "accept-encoding")}
            c.request(self.command, self.path, body, headers)
            resp = c.getresponse()
            data = resp.read()
            with seen.lock:
                try:
                    good = resp.status == 200 and json.loads(data).get("code") == 0
                except (ValueError, AttributeError):
                    good = False
                if not good:
                    seen.stats["upstream_errors"] += 1
                    seen.stats[f"status_{resp.status}"] += 1
                    if resp.status == 429:
                        ident = seen.frames.get(hashlib.sha256(body).digest()) if upload else None
                        kind = (ident[0] if ident else "plugin") if upload else (
                            "heartbeat" if self.path.endswith("/heartbeat") else "other")
                        seen.stats[f"limited_{kind}"] += 1
                    if b"bad_observed_at" in data:
                        seen.stats["bad_observed_at"] += 1
                elif upload:
                    seen.stats["plugin_http_ok"] += 1
                    ident = seen.frames.get(hashlib.sha256(body).digest())
                    if ident:
                        seen.accepted[ident] += 1
                    else:
                        try:
                            raw = zlib.decompress(body)
                        except zlib.error:
                            raw = body
                        for plugin in (b"os_monitor", b"sysinfo_collector", b"security_sensor", b"security-sensor"):
                            if raw.startswith(field(1, plugin)):
                                seen.stats[plugin.decode()] += 1
                elif self.path.endswith("/heartbeat"):
                    seen.stats["heartbeat_ok"] += 1
            self.send_response(resp.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            c.close()

    do_GET = do_POST = do_PUT = do_PATCH = forward
