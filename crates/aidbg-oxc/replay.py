"""Evaluate the client checker using the private inventory. No script is executed."""
from collections import Counter
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[2]
data = root / "artifacts/ts-inventory"
out = root / "artifacts/oxc-trial"
out.mkdir(exist_ok=True, parents=True)
subprocess.run(["cargo", "build", "--locked", "-p", "aidbg-oxc", "--example", "replay"], cwd=root, check=True)
for group in ("audit-cases", "live-scripts", "static-exercises", "mutations"):
    path = data / (group + ".jsonl")
    if not path.exists():
        continue
    rows = list(map(json.loads, path.read_text().splitlines()))
    args = [root / "target/debug/examples/replay"]
    if (data / "m02-layouts.json").exists():
        args.append(data / "m02-layouts.json")
    results = list(map(json.loads, subprocess.check_output(args, input=path.read_bytes()).splitlines()))
    baseline = data / (group + ".baseline.jsonl")
    refs = list(map(json.loads, baseline.read_text().splitlines())) if baseline.exists() else [None] * len(rows)
    stats = Counter()
    for row, ref, result in zip(rows, refs, results, strict=True):
        assert row["id"] == result["id"]
        stats["total"] += 1
        stats["valid_js"] += int(result["valid"])
        if group == "audit-cases":
            assert row["status"] in ("completed", "failed", "check_failed")
            expected = row["status"] != "check_failed"
        elif ref and not ref["needsTarget"] and row.get("group") != "audit":
            assert ref["id"] == row["id"] and ref["sha"] == row["sha"]
            expected = ref["ok"]
        else:
            continue
        result["expected"] = expected
        stats["paired"] += 1
        if result["ok"] and not result["valid"]:
            raise RuntimeError(f"Invalid JavaScript after erasure in {group} #{row['id']}")
        if result["ok"] and result["skipped"]:
            stats["partial_expected_accept" if expected else "partial_expected_reject"] += 1
        elif result["ok"]:
            stats["accepted" if expected else "missed"] += 1
        else:
            stats["false_rejection" if expected else "rejected"] += 1
    print(group, dict(stats))
    (out / (group + ".json")).write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
