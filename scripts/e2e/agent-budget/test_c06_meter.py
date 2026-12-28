"""Check archived PID 1 sampling and recompute the reported values."""
import json
import unittest
from pathlib import Path

import c06_meter as meter


class SensorIdle(unittest.TestCase):
    def test_process_fields(self):
        # Include child counters and verify their exclusion.
        row = "1 (sensor) S 0 1 1 0 0 0 11 22 33 44 70 9 4 3 20 0 7 0 125001 1048576 201"
        self.assertEqual(meter.point("2.25 4160 " + row), (2.25, 79, 4160*1024, 125001))
        with self.assertRaises(ValueError):
            meter.point("2.25 4160 " + row.replace("sensor", "other"))

    def test_idle_report(self):
        data = json.loads((Path(__file__).resolve().parents[3] / "docs/reports/c06/idle.json").read_bytes())
        self.assertEqual([data[k] for k in ("image", "sensor", "manifest")],
                         [meter.IMAGE, meter.SENSOR, meter.CONFIG])
        self.assertEqual([s["mode"] for s in data["states"]], ["disabled", "degraded"])
        for state in data["states"]:
            self.assertEqual((state["exit"], state["stdout_bytes"]), (0, 0))
            mark = "enabled=false" if state["mode"] == "disabled" else "tier=none"
            self.assertIn(mark, state["diagnostic"][0])
            series = state["series"]
            self.assertEqual(len(series), 63)
            self.assertGreaterEqual(series[-1][0], 310)
            self.assertTrue(all(b[0] > a[0] and b[1] >= a[1] for a, b in zip(series, series[1:])))
            self.assertTrue(all(p[2] > 0 for p in series))
            self.assertEqual(max(p[2] for p in series), state["peak_rss_bytes"])
            rates = [100 * (b[1] - a[1]) / state["hz"] / (b[0] - a[0])
                     for a, b in zip(series, series[60:]) if b[0] - a[0] >= 300]
            self.assertAlmostEqual(max(rates), state["max_5min_core_percent"], places=5)
