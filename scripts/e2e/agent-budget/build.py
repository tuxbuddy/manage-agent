#!/usr/bin/env python3
"""Build the A06 pair and two explicitly versioned extensions, outside the checkout."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = runpy.run_path(str(ROOT / "scripts/ci/collector-pair.py"))
DEPLOY = "58896d547b145e16489c1433e360a6ddfc3dc32e"
SENSOR = "f4f5bb3f46bee6a3d950fdfa3d1f3497836746e1"
CONFIG_SHA = "03bb0d210641de3d0fbdaf9104c2172717f887055024e764d161f6f4617e6802"
ALPINE = "alpine@sha256:b5ac4df5e99669dffdfe70f57cf3002dc86c84de66424814811c8c035428ed4a"


def run(*args, **opts):
    subprocess.run(args, check=True, **opts)


def local_engine():
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True, timeout=15)
    if os.environ.get("DOCKER_HOST") or not endpoint.strip().startswith("unix://"):
        raise RuntimeError("local Docker socket required")


def verify_inputs(root, meta):
    tree = root / "pair"
    actual = {str(p.relative_to(tree)): hashlib.sha256(p.read_bytes()).hexdigest() for p in tree.rglob("*")
              if p.is_file() and p != tree / "evidence.json"}
    if not actual or actual != meta["sha256"]:
        raise ValueError("agent, plugin or manifest changed since build")
    for name, key in [("service", "service"), ("service.yaml", "template")]:
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != meta[key]:
            raise ValueError(f"{name} changed since build")


def fetch(url, dest, expected):
    run("curl", "-fsSL", "--retry", "4", "--max-time", "300", "-o", dest, url)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != expected:
        raise ValueError(f"digest mismatch: {dest.name}")


def main(out):
    if os.uname().sysname != "Linux" or os.uname().machine != "aarch64":
        raise SystemExit("native Linux arm64 required")
    if not os.environ.get("CC"):
        raise SystemExit("set CC to a Linux arm64 musl compiler")
    local_engine()
    out.mkdir(parents=True, exist_ok=False)
    run("docker", "pull", "--platform", "linux/arm64", ALPINE)
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / "releases").mkdir()
        raw = f"https://raw.githubusercontent.com/tuxbuddy/deploy/{DEPLOY}/"
        fetch(raw + "releases/candidate.json", work / "releases/candidate.json", PAIR["LOCKS"]["candidate"])
        components = PAIR["read_lock"](work, "candidate")
        server = components["manage-service"]
        fetch(f"https://github.com/tuxbuddy/manage-service/releases/download/{server['ref']}/{server['asset']}",
              out / "service", server["sha256"])
        (out / "service").chmod(0o555)
        fetch(raw + "configs/manage-service.yaml", out / "service.yaml", CONFIG_SHA)
        (out / "service.yaml").chmod(0o444)
        repo = work / "plugins"
        run("git", "clone", "--quiet", "https://github.com/tuxbuddy/manage-plugins.git", repo)
        PAIR["checkout"](ROOT, components["manage-agent"], work / "host")
        PAIR["checkout"](repo, components["manage-plugins"], work / "external")
        for item in components["manage-plugins"]["host_modules"].values():
            PAIR["checkout"](repo, item)
        tree = out / "pair"
        PAIR["compile_set"](work, tree, components, True)
        run("git", "-C", repo, "checkout", "--quiet", "--detach", SENSOR)
        env = dict(os.environ, GOWORK="off", CGO_ENABLED="0", GOFLAGS="-mod=readonly -buildvcs=false")
        for path, binary, pkg, manifest in [
                (work / "external/relay", "relay", ".", "relay.yaml"),
                (repo / "security-sensor", "security_sensor", "./cmd/sensor", "security_sensor.yml")]:
            dest = tree / "plugins" / binary
            dest.mkdir()
            run("go", "build", "-trimpath", "-ldflags=-s -w", "-o", dest / binary, pkg, cwd=path, env=env)
            shutil.copyfile(path / manifest, tree / "plugin-conf" / manifest)
            if binary == "security_sensor":
                shutil.copyfile(path / "security_sensor.conf.yml", dest / "security_sensor.conf.yml")
        details = json.loads((tree / "evidence.json").read_text())
        details.update(service=server["sha256"], template=CONFIG_SHA, deploy=DEPLOY, sensor=SENSOR,
                       base=ALPINE, go=subprocess.check_output(["go", "version"], text=True).strip(),
                       compiler=subprocess.check_output([os.environ["CC"], "--version"], text=True).splitlines()[0])
        for path in tree.rglob("*"):
            if path.is_file() and path.name != "evidence.json":
                details["sha256"][str(path.relative_to(tree))] = hashlib.sha256(path.read_bytes()).hexdigest()
        (out / "build.json").write_text(json.dumps(details, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
