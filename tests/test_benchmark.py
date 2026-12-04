import copy
import hashlib
import io
import json
import platform
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import benchmark as b


def report(median=3, p95=5, n=20):
    return {
        "schema": 1,
        "device": {"id": "host A", "cpu": "model"},
        "config": {"fixtures": {"D04": "hash"}},
        "id": "old",
        "commit": "abcdef",
        "dirty": False,
        "verdict": "BASELINE",
        "summary": {"ms/status": {"median": median, "p95": p95, "n": n}},
    }


class Comparison(unittest.TestCase):
    def test_alternating_order_and_review_preserve_original(self):
        order = []

        def collect(work, targets, index, profile):
            order.append(work.name)
            return {
                "ms": {"status": [1 if work.name == "old" else 2]},
                "profile": profile,
                "memory_kib": {},
                "workers": [],
                "snapshots": [],
            }

        def metadata(args, work, *unused):
            r = report()
            r["config"]["rounds"] = args.rounds
            r["device"].update(host="test", model="test", arch="test", kernel="test")
            return dict(r, id=work.name, profiles=args.profiles, fixture_set="targets")

        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            args = SimpleNamespace(store=Path(tmp), rounds=3, profiles=0, fixtures=None)
            builds = [(Path(name), {}, "") for name in ("old", "new")]
            with (
                patch.object(b, "fixtures", return_value=(None, None)),
                patch.object(b, "metadata", metadata),
                patch.object(b, "collect", collect),
            ):
                self.assertEqual(b.record(args, builds), 1)
            self.assertEqual(order, ["old", "new", "new", "old", "old", "new"])
            diff = SimpleNamespace(
                store=args.store,
                base="old",
                current="new",
                detail=False,
                tradeoff=["ms/status=1 ms for an extra check"],
            )
            self.assertEqual(b.compare(diff), 0)
            saved = b.lookup(args.store, "new")
            self.assertEqual((saved["verdict"], saved["paired_with"]), ("FAIL", "old"))
            (review,) = (args.store / "reviews").glob("*.md")
            self.assertIn("1 ms for an extra check", review.read_text())

    def test_pinned_fixtures_are_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hashes = {k: hashlib.sha256(k.encode()).hexdigest() for k in ("session", "D04")}
            path = root / "fixtures" / hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
            path.mkdir(parents=True)
            for name in hashes:
                (path / name).write_text(name)
            pinned = {"config": {"fixtures": hashes}, "device": {"arch": platform.machine()}}
            self.assertEqual(b.fixtures(root, root, pinned), (path, hashes))
            (path / "D04").write_text("different")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                b.fixtures(root, root, pinned)

    def test_same_cpu_different_machine(self):
        new = report()
        new["device"]["id"] = "host B"
        with self.assertRaisesRegex(ValueError, "device"):
            b.evaluate(new, report())

    def test_content_and_sample_mismatch(self):
        new = report()
        new["config"]["fixtures"]["D04"] = "changed"
        with self.assertRaisesRegex(ValueError, "config"):
            b.evaluate(new, report())
        for new in (report(n=2), dict(report(), summary={})):
            with self.assertRaisesRegex(ValueError, "counts"):
                b.evaluate(new, report())

    def test_budgets_and_relative_noise_floor(self):
        self.assertIn("ms/status", b.evaluate(report(12)))
        self.assertFalse(b.evaluate(report(0.3), report(0.1)))
        self.assertFalse(b.evaluate(report(3.55), report()))
        self.assertIn("median regression", b.evaluate(report(4), report())["ms/status"])
        self.assertIn("p95 regression", b.evaluate(report(p95=8), report())["ms/status"])
        self.assertFalse(b.evaluate(report(p95=8, n=19), report(n=19)))

    def test_memory_coverage_and_scoped_tradeoff(self):
        old = report()
        rss, evidence = "MiB/live.server.peak_rss", "coverage/frames"
        for key in (rss, evidence):
            old["summary"][key] = {"median": 30, "n": 10}
        new = copy.deepcopy(old)
        new["summary"][rss]["median"] = 40
        new["summary"][evidence]["median"] = 29
        b.assess(new, old, {rss: "index"})
        self.assertEqual(new["verdict"], "FAIL")
        b.assess(new, old, {rss: "index", evidence: "incorrect frames removed"})
        self.assertEqual(new["verdict"], "TRADEOFF")
        with self.assertRaisesRegex(ValueError, "flagged"):
            b.assess(new, old, {"*": "ignore"})

    def test_history_skips_unusable_baselines(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            for i, changes in enumerate(
                ({}, {"dirty": True}, {"verdict": "FAIL"}, {"verdict": "ERROR"}, {"device": {"id": "other"}})
            ):
                path = store / str(i)
                path.mkdir()
                b.save(path / "report.json", dict(report(), id=str(i), **changes))
            self.assertEqual(b.baseline(store, report())["id"], "0")
            with self.assertRaisesRegex(ValueError, "matching"):
                b.lookup(store, "abcd")

    def test_profile_is_separate_and_p95_is_nearest_rank(self):
        row = {
            "profile": False,
            "ms": {"status": list(range(1, 21))},
            "workers": [],
            "memory_kib": {},
            "snapshots": [],
        }
        profile = dict(
            row,
            profile=True,
            ms={"status": [999]},
            workers=[
                {"case": "status", "worker_ns": 2000000, "phases_ns": {"other": 2000000}, "counts": {}},
                {"case": "status", "phase": "event", "elapsed_ns": 3000000},
            ],
        )
        summary = b.summarize([row, profile])
        self.assertEqual(summary["ms/status"], {"n": 20, "median": 10.5, "p95": 19})
        self.assertEqual(summary["phase/status/other"]["median"], 2)
        self.assertEqual(summary["wait/status/event"]["median"], 3)
        self.assertEqual(summary["profile/status"]["median"], 999)


if __name__ == "__main__":
    unittest.main()
