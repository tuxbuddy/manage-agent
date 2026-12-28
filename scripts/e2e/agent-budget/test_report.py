"""Offline tests for the agent budget reader. No Docker, network or Go required."""
import datetime
import hashlib
import json
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zlib

import build
import chart
import fixture
import report

ARCHIVE = Path(__file__).resolve().parents[3] / "docs/reports/b02"


def series(n=61):
    return [dict(t=i * 5, usage_us=50000 * i, group_bytes=42, group_peak_bytes=49, disk_bytes=1, allocated=2,
                 traffic_ok=i, traffic_failed=0, http={"heartbeat_ok": i},
                 metrics={'telemetry_queue_depth{tier="' + tier + '"}': 0
                          for tier in ("metrics", "events", "artifacts")} |
                         {"telemetry_spool_bytes": 0, "telemetry_spool_items": 0,
                          'telemetry_upload_failures_total{tier="events"}': i},
                 tree=[dict(name="manage-agent", pid=5, parent=2, started=1, ticks=4*i, rss_bytes=30*report.MIB),
                       dict(name="relay", pid=8, parent=5, started=3, ticks=i, rss_bytes=20*report.MIB)])
            for i in range(n)]


def describe(rows):
    return report.describe(rows, 100, None, 5)


class TestBudget(unittest.TestCase):
    def test_only_local_docker(self):
        with mock.patch.dict(build.os.environ, {}, clear=True), mock.patch.object(
                build.subprocess, "check_output", return_value="ssh://example.invalid"):
            with self.assertRaises(RuntimeError):
                build.local_engine()

    def test_inputs_must_match_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pair").mkdir()
            contents = b"fixed"
            digest = hashlib.sha256(contents).hexdigest()
            files = ["service", "service.yaml", "pair/daemon"]
            for name in files:
                (root / name).write_bytes(contents)
            meta = dict(service=digest, template=digest, sha256={"daemon": digest})
            build.verify_inputs(root, meta)
            for name in files + ["pair/new"]:
                (root / name).write_bytes(b"changed")
                with self.subTest(field=name), self.assertRaises(ValueError):
                    build.verify_inputs(root, meta)
                (root / name).write_bytes(contents)

    def test_inclusive_bounds_checked_before_rounding(self):
        rows = series()
        r = describe(rows)
        self.assertEqual(r["windows"], 1)
        self.assertTrue(r["cpu_pass"] and r["rss_pass"])
        self.assertEqual([p["max_5m_pct"] for p in r["processes"]], [.8, .2])
        rows[-1]["usage_us"] += 1
        rows[-1]["tree"][0]["rss_bytes"] += 1
        r = describe(rows)
        self.assertFalse(r["cpu_pass"] or r["rss_pass"])

    def test_duration_and_rolling_peak(self):
        short = describe(series(60))
        self.assertIsNone(short["cpu_pass"])
        rows = series()
        rows[-1]["t"] = 301
        self.assertIsNone(describe(rows)["max_5m_pct"])
        rows = series(63)
        rows[-1]["usage_us"] += 3000000
        r = describe(rows)
        self.assertEqual((r["windows"], r["max_5m_pct"]), (3, 2.0))

    def test_bad_tree(self):
        for field, value in (("parent", 8), ("parent", 9), ("pid", 5), ("ticks", -1)):
            rows = series(3)
            rows[-1]["tree"][1][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                describe(rows)
        rows = series(3)
        rows[-1]["tree"].pop(0)
        with self.assertRaises(ValueError):
            describe(rows)

    def test_pid_reuse_does_not_join_cpu(self):
        rows = series(63)
        for row in rows[31:]:
            row["tree"][1].update(started=1000, ticks=0)
        procs = describe(rows)["processes"]
        self.assertEqual(len(procs), 3)
        self.assertTrue(all(p["max_5m_pct"] is None for p in procs[1:]))
        rows[-1]["tree"][0]["started"] += 1
        with self.assertRaises(ValueError):
            describe(rows)

    def test_sample_and_counter_resets(self):
        for field in ["usage_us", "t", "traffic_ok", "http", "metrics"]:
            rows = series(5)
            rows[2][field] = rows[0][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                describe(rows)
        rows = series()
        with self.assertRaises(ValueError):
            report.describe(rows, 100, rows[0], 5)

    def test_drain_requires_three_empty_samples_and_no_refill(self):
        rows = series(5)
        self.assertIsNone(report.drained(rows[:2]))
        rows[2]["metrics"]["telemetry_spool_bytes"] = 1
        self.assertIsNone(report.drained(rows))
        rows.extend(series(6)[-1:])
        self.assertEqual(report.drained(rows), dict(first=15, confirmed=25))
        rows[-1]["metrics"]['telemetry_queue_depth{tier="events"}'] = 1
        self.assertIsNone(report.drained(rows))

    def test_missing_sequences_and_duplicates(self):
        item = dict(accepted=2, generated=4, repeated=0, missing=[2, 4])
        self.assertTrue(report.sequence_ok(item, 4))
        for change in (dict(repeated=1), dict(missing=[1, 1]), dict(missing=[0, 4]), dict(accepted=1)):
            self.assertFalse(report.sequence_ok(item | change, 4))

    def test_event_timestamp_is_second_precision_utc(self):
        raw = zlib.decompress(fixture.payload("events", 8))
        event = json.loads(raw[raw.index(b"{"):])
        self.assertEqual(event["resource_id"], "fixture-8")
        self.assertEqual(len(event["observed_at"]), 20)
        datetime.datetime.strptime(event["observed_at"], "%Y-%m-%dT%H:%M:%SZ")

    def test_quick_or_unknown_format_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            for version, quick in [(2, True), (99, False)]:
                (p / "environment.json").write_text(json.dumps(dict(format_version=version, quick=quick,
                                                                   ticks=100, arch="aarch64")))
                with self.assertRaises(ValueError):
                    report.summary(p)


class TestArchive(unittest.TestCase):
    def test_raw_digests(self):
        expected = {}
        for line in (ARCHIVE / "SHA256SUMS.raw").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertNotIn(name, expected)
            expected[name] = digest
        files = [p for case in ("initial", "repeat") for p in (ARCHIVE / case).glob("*")
                 if p.name not in {"summary.json", "series.csv", "series.svg"}]
        files.extend(ARCHIVE / f for f in ("disabled.json", "daemon-linux.txt", "contracts.txt"))
        self.assertTrue(files)
        self.assertEqual(expected, {str(p.relative_to(ARCHIVE)): hashlib.sha256(p.read_bytes()).hexdigest()
                                   for p in files})

    def test_input_consistency(self):
        a, b = (json.loads((ARCHIVE / name / "environment.json").read_text()) for name in ("initial", "repeat"))
        for key in ("components", "modules", "service", "template", "deploy", "sensor", "base", "go", "compiler"):
            with self.subTest(field=key):
                self.assertEqual(a[key], b[key])
        # Independent CGO builds. Keep each exact host separate, even for identical source revisions.
        expected = (
            "0f10503af81e52f6df9816f60195cb7560ffc7cc965e9db6c69609e6ebb3e471",
            "b910cbd8cfbedbc67de92efdce6a72e6bde504f6fa8185b7cc3df79ed366aedb",
        )
        self.assertEqual(tuple(entry["sha256"]["manage-agent"] for entry in (a, b)), expected)
        self.assertEqual({k: v for k, v in a["sha256"].items() if k != "manage-agent"},
                         {k: v for k, v in b["sha256"].items() if k != "manage-agent"})
        sensor = json.loads((ARCHIVE / "disabled.json").read_text())
        self.assertEqual(sensor["binary"], b["sha256"]["plugins/security_sensor/security_sensor"])
        self.assertEqual(sensor["manifest"], b["sha256"]["plugin-conf/security_sensor.yml"])
        self.assertEqual(sensor["network"], "none")
        self.assertEqual((sensor["disabled_message"], sensor["stdout_bytes"], sensor["exit"]), (True, 0, 0))

    def test_changed_counts_fail_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "copy"
            shutil.copytree(ARCHIVE / "repeat", d)
            p = d / "idle.json"
            info = json.loads(p.read_text())
            info["http"]["upstream_errors"] = info["http"].get("upstream_errors", 0) + 1
            info["http"]["plugin_http_ok"] += 1
            info["http"]["forced_503"] += 1
            info["ingest_delta"]["duplicate"] += 1
            info["fixture"]["metrics"]["repeated"] += 1
            p.write_text(json.dumps(info))
            issues = report.failures(report.summary(d))
            self.assertTrue({"ingestion", "sequence", "rate_accounted", "acknowledged", "attempts"}.issubset(issues))

    def test_rebuild_both(self):
        for label in ("initial", "repeat"):
            d = ARCHIVE / label
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                curve = Path(tmp) / "series.csv"
                r = report.summary(d, curve)
                self.assertEqual(r, json.loads((d / "summary.json").read_text()))
                self.assertEqual(curve.read_bytes(), (d / "series.csv").read_bytes())
                self.assertEqual(chart.draw(d).encode(), (d / "series.svg").read_bytes())
                if label == "initial":
                    self.assertTrue({"events", "ingestion", "drained"}.issubset(report.failures(r)))
                else:
                    self.assertEqual(report.failures(r), [])
                    self.assertNotIn("breaker", r["over_cpu"])
                    self.assertEqual(r["no_5m_window"], ["resumed", "breaker"])


if __name__ == "__main__":
    unittest.main()
