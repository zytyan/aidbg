import csv
import json
import unittest

import bench


class Replay(unittest.TestCase):
    def test_reference(self):
        for name in ("b050656", "e1b7ba8", "eef095c", "2deefa0"):
            with self.subTest(candidate=name):
                self.check_reference(bench.HERE/name)
        for name in ("eef095c", "2deefa0"):
            self.check_reference(bench.HERE/name/"reverse", reverse=True)

    def test_encoding_comparison(self):
        root = bench.HERE/"2deefa0"/"width"
        meta = json.loads((root/"manifest.json").read_text())
        self.assertEqual(meta["commits"][0], meta["commits"][1])
        self.assertEqual(meta["encoding"], ["wide","compact"])
        self.assertNotEqual(meta["binaries"][0], meta["binaries"][1])
        self.check_reference(root)
        self.check_reference(root/"reverse", reverse=True)

    def check_reference(self, root, reverse=False):
        manifest = json.loads((root/"manifest.json").read_text())
        if reverse:
            original = json.loads((root.parent/"manifest.json").read_text())
            self.assertEqual(manifest["commits"], original["commits"][::-1])
            self.assertEqual(manifest["client"], original["client"])
            if "encoding" in original:
                self.assertEqual(manifest["encoding"], original["encoding"][::-1])
            for current, previous in zip(manifest["binaries"], reversed(original["binaries"])):
                self.assertEqual(current["aidbg-server"], previous["aidbg-server"])
        else:
            self.assertTrue(manifest["commits"][1].startswith(root.parent.name if root.name == "width" else root.name))
        self.assertEqual(manifest["cases"], bench.sha(bench.HERE/"cases.json"))
        cpu = json.loads((root/"cpu.json").read_text())
        summary = json.loads((root/"summary.json").read_text())
        with (root/"samples.csv").open() as f:
            reader = csv.DictReader(f)
            self.assertEqual(reader.fieldnames, bench.COLUMNS)
            samples = list(reader)
        self.assertEqual(len(samples), 1200)
        for i, rev in enumerate(manifest["commits"]):
            rows = []
            seen = set()
            for row in samples:
                if not rev.startswith(row["commit"]):
                    continue
                if manifest["commits"][0]==manifest["commits"][1] and not row["run"].startswith(("before","after")[i]):
                    continue
                case = row["case"]
                key = row["run"], case, int(row["sample"])
                self.assertNotIn(key, seen)
                seen.add(key)
                self.assertEqual(int(row["reads"]), bench.READS[case])
                self.assertEqual(row["threads"], "14")
                rows.append([case, key[-1], bench.READS[case], 14, float(row["max_stop_ms"]), float(row["rpc_ms"])])
            metrics = bench.timing(rows, cpu[i], manifest["rounds"])
            for case, values in metrics.items():
                for k, v in values.items():
                    self.assertAlmostEqual(v, summary["timing"][case][k][i])

    def test_incomplete_audit_rejected(self):
        with self.assertRaisesRegex(ValueError, "gap"):
            list(bench.audited([dict(kind="gap", data={})], {}))
        requests = {5: ("empty", 0, 3.2)}
        records = [dict(kind="dispatch", data=dict(call=1, rpc_id=5))]
        for tid in range(14):
            for state, stamp in [("stopped", 125), ("resumed", 1125+tid)]:
                records.append(dict(kind="engine", data=dict(call=1, event="thread", tid=tid, state=state, us=stamp)))
        self.assertEqual(list(bench.audited(records, requests)), [["empty", 0, 0, 14, 1.013, 3.2]])
        with self.assertRaises(AssertionError):
            list(bench.audited(records[:-1], requests))
        with self.assertRaises(AssertionError):
            list(bench.audited(records, {5: ("fmt", 0, 3.2)}))


if __name__ == "__main__":
    unittest.main()
