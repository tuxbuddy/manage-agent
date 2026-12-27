#!/usr/bin/env python3
"""Rebuild the two Linux/arm64 collector sets from the A02 input records."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

LOCKS = {
    "stable": "b1e8bd2dab56ae231f280b5199baad8d99d2404f441f5fd66c05c01eb3c566a0",
    "candidate": "4269ca2d5758ad17aabdfade2ebcfb00e030672ca38259eb4c04a7f903e400ee",
}
PLUGINS = ("os-monitor", "sysinfo-collector")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def read_lock(folder, channel):
    data = (folder / "releases" / (channel + ".json")).read_bytes()
    require(sha(data) == LOCKS[channel], f"{channel} input changed, use the pinned A02 revision")
    return json.loads(data)["components"]


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def checkout(repo, record, target=None):
    commit, ref = record["commit"], record["ref"]
    revision = ref if ref == commit else "refs/tags/" + ref
    actual = git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    require(actual == commit, f"{ref} changed or missing")
    archive = git(repo, "archive", "--format=tar", commit)
    require(sha(archive) == record["source_sha256"], f"source mismatch: {ref}")
    if target is not None:
        target.mkdir()
        subprocess.run(["tar", "-xf", "-", "-C", target], input=archive, check=True)
    print(f"verified {ref} {commit}", flush=True)


def compile_set(work, out, components, candidate):
    host = work / "host"
    collectors = work / "external" if candidate else host / "plugins"
    out.mkdir()
    conf = out / "plugin-conf"
    conf.mkdir()
    env = dict(os.environ, GOWORK="off", GOOS="linux", GOARCH="arm64",
               CGO_ENABLED="1", GOFLAGS="-mod=readonly -buildvcs=false", GOTOOLCHAIN="go1.27.5")
    sources = {}

    def build(directory, target, flags, package):
        subprocess.run(["go", "mod", "verify"], cwd=directory, env=env, check=True)
        subprocess.run(["go", "build", "-trimpath", *flags, "-o", target, package],
                       cwd=directory, env=env, check=True)
        info = subprocess.check_output(["go", "version", "-m", target], cwd=directory, env=env, text=True)
        modules = [line.strip() for line in info.splitlines() if "github.com/tuxbuddy/" in line
                   and line.lstrip().startswith(("mod", "dep", "path", "=>"))]
        require(modules, f"missing module provenance: {target.name}")
        sources[target.name] = modules

    ref = components["manage-agent"]["commit"]
    date = git(AGENT, "show", "-s", "--format=%cI", ref).decode().strip()
    package = "github.com/tuxbuddy/manage-agent/internal/version."
    ldflags = (f"-X {package}Version=0.6.0 -X {package}Commit={ref} "
               f"-X {package}BuildDate={date} -s -w -extldflags -static")
    build(host, out / "manage-agent", ["-tags", "osusergo,netgo", "-ldflags", ldflags], "./cmd/manage-agent")

    env["CGO_ENABLED"] = "0"
    for slug in PLUGINS:
        name = slug.replace("-", "_")
        src = collectors / slug
        dst = out / "plugins" / name
        dst.mkdir(parents=True)
        build(src, dst / name, ["-ldflags", "-s -w"], ".")
        if (src / "app.conf.yml").is_file():
            shutil.copyfile(src / "app.conf.yml", dst / "app.conf.yml")
        manifest = src / (name + ".yml")
        require(f"exec_path: /opt/manage-agent/plugins/{name}/{name}" in manifest.read_text(),
                f"unexpected load path: {name}")
        shutil.copyfile(manifest, conf / manifest.name)
    paths = sorted(p for p in out.rglob("*") if p.is_file())
    output = {"components": {k: v["commit"] for k, v in components.items()
                             if k in ("manage-agent", "manage-plugins")},
              "modules": sources, "sha256": {str(p.relative_to(out)): sha(p.read_bytes()) for p in paths}}
    (out / "evidence.json").write_text(json.dumps(output, indent=2) + "\n")


AGENT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy", required=True, type=Path)
    parser.add_argument("--plugins", required=True, type=Path)
    parser.add_argument("--out", type=Path, help="new directory; omit to check inputs only")
    args = parser.parse_args()
    if args.out:
        args.out = args.out.resolve()
        require(not args.out.exists(), "refusing to reuse an existing output directory")
    records = {channel: read_lock(args.deploy, channel) for channel in LOCKS}
    with tempfile.TemporaryDirectory() as tmp:
        for channel, components in records.items():
            work = Path(tmp) / channel
            work.mkdir()
            checkout(AGENT, components["manage-agent"], work / "host")
            if channel == "candidate":
                external = components["manage-plugins"]
                checkout(args.plugins, external, work / "external")
                for item in external["host_modules"].values():
                    checkout(args.plugins, item)
        if args.out:
            args.out.mkdir()
            for channel, components in records.items():
                compile_set(Path(tmp) / channel, args.out / channel, components, channel == "candidate")


if __name__ == "__main__":
    main()
