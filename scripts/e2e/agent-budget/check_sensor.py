#!/usr/bin/env python3
"""Read the disabled daemon's own stderr. Run the pinned binary without an agent or network."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from build import ALPINE, local_engine

BINARY = "1255f47e6d563d4cc6e7f1aae27a77cda3422dfc3452a628f19803944066b037"
MANIFEST = "1864e5de6501fe03e3128861dc82ef7c89ad9fac5bd566f308ad9411b19a4670"
LAYER = "sha256:9a47fce9f53680ba207d0536d94f1ed4c16d65db13dc6cea7af8daed9fd072b0"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


def check(pair, image):
    local_engine()
    base = json.loads(docker("image", "inspect", image))[0]
    if base["RootFS"]["Layers"] != [LAYER] or base["Os"] != "linux" or base["Architecture"] != "arm64":
        raise RuntimeError("unexpected base image")
    binary = (pair / "plugins/security_sensor/security_sensor").read_bytes()
    original = (pair / "plugin-conf/security_sensor.yml").read_bytes()
    if hashlib.sha256(binary).hexdigest() != BINARY or hashlib.sha256(original).hexdigest() != MANIFEST:
        raise RuntimeError("requires the archived sensor binary and unmodified default manifest")
    config = original.replace(b"\nenable: false\n", b"\nenable: true\n", 1)
    if config == original or b"\n  enabled: false\n" not in config:
        raise RuntimeError("unexpected sensor configuration")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sensor").write_bytes(binary)
        (root / "manifest").write_bytes(config)
        (root / "sensor").chmod(0o555)
        (root / "manifest").chmod(0o444)
        cid = docker("run", "-d", "--pull=never", "--network=none", "--read-only", "--user=65534:65534",
                     "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=64m", "--pids-limit=32",
                     "-v", f"{root}/sensor:/sensor:ro", "-v", f"{root}/manifest:/manifest:ro",
                     "-e", "MANAGE_PLUGIN_CONFIG=/manifest", "--entrypoint=/sensor", base["Id"])
        try:
            time.sleep(5)
            info = json.loads(docker("inspect", cid))[0]
            if not info["State"]["Running"] or info["HostConfig"]["NetworkMode"] != "none":
                raise RuntimeError("no isolated disabled daemon")
            docker("stop", "-t", "10", cid)
            status = int(docker("inspect", "-f", "{{.State.ExitCode}}", cid))
            logs = subprocess.run(["docker", "logs", cid], check=True, capture_output=True, timeout=10)
            lines = logs.stderr.splitlines()
            if (status or logs.stdout or len(lines) != 1 or not lines[0].startswith(b"security_sensor.enabled=false")):
                raise RuntimeError("unexpected output or exit status")
            return dict(binary=BINARY, manifest=MANIFEST, effective_manifest=hashlib.sha256(config).hexdigest(),
                        image=base["Id"], layer=LAYER, network="none", observed_seconds=5, running=True,
                        stdout_bytes=len(logs.stdout), stderr_lines=len(lines), disabled_message=True, exit=status)
        finally:
            subprocess.run(["docker", "rm", "-f", cid], stdout=subprocess.DEVNULL, check=True, timeout=20)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pair", type=Path)
    ap.add_argument("--image", default=ALPINE, help="local image with the same uncompressed layer")
    args = ap.parse_args()
    print(json.dumps(check(args.pair, args.image), indent=2))
