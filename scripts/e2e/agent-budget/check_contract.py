#!/usr/bin/env python3
"""Replay only the pinned, unmodified A06 and service v0.9.0 decoders offline."""
import argparse
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zlib

from fixture import field, payload

SOURCES = {
    "agent": ("3fd5fa4e7f36489c665470d687939839525467a5", "internal/httpreport"),
    "service": ("2ba74293b723f689224e5a9be7e9fbae681aee4d", "internal/app/plugindata"),
}


def inputs(root):
    good = payload("events", 1)
    raw = zlib.decompress(good)
    body = raw[raw.index(b"{"):]
    event = json.loads(body)
    if not raw.endswith(field(11, body)):
        raise ValueError("unexpected SDK frame")
    event["observed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    invalid = raw[:-len(field(11, body))] + field(11, json.dumps(event).encode())
    # Empty body tests type dispatch only. No detection engine or security event is involved.
    probe = field(1, b"security-sensor") + field(2, b"1.0.0") + bytes([80, 46]) + field(11, b"{}")
    (root / "bad.bin").write_bytes(zlib.compress(invalid))
    (root / "good.bin").write_bytes(good)
    (root / "dispatch.bin").write_bytes(zlib.compress(probe))


def check(repo, component, root):
    rev, package = SOURCES[component]
    dest = root / component
    dest.mkdir()
    archive = root / (component + ".tar")
    subprocess.run(["git", "-C", repo, "archive", "--format=tar", "-o", archive, rev], check=True)
    subprocess.run(["tar", "-xf", archive, "-C", dest], check=True)
    test = Path(__file__).resolve().parent / "testdata" / (component + "_test.go")
    target = dest / package / "b02_contract_test.go"
    shutil.copyfile(test, target)
    env = dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local", B02_INPUT=str(root),
               GOFLAGS="-mod=readonly -buildvcs=false -p=1")
    subprocess.run(["go", "test", "-count=1", "-run", "^TestB02Contract$", "-v", "./" + package],
                   cwd=dest, env=env, check=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("service", type=Path, help="local clone containing the v0.9.0 commit")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs(root)
        check(Path(__file__).resolve().parents[3], "agent", root)
        check(args.service, "service", root)
