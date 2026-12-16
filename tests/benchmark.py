#!/usr/bin/env python3
"""Build, record and compare local aidbg release benchmarks."""

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from benchmark_cases import collect

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STORE = ROOT / "artifacts" / "benchmarks"
BINS = ("aidbg", "aidbg-server")


def output(*cmd, cwd=ROOT):
    return subprocess.check_output(cmd, cwd=cwd, text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    try:
        return Path(path).read_text().strip("\x00\n ")
    except OSError:
        return ""


def device():
    identity = read("/etc/machine-id")
    if len(identity) != 32 or not int(identity, 16):
        raise ValueError("A unique /etc/machine-id is required for local comparisons")
    pairs = (line.split(":", 1) for line in read("/proc/cpuinfo").splitlines() if ":" in line)
    fields = {k.strip(): v.strip() for k, v in pairs}
    hardware = fields.get("Serial", "") + read("/sys/class/dmi/id/product_uuid")
    model = read("/proc/device-tree/model") or read("/sys/class/dmi/id/product_name")
    if not model and "WSL" in platform.release():
        model = "WSL virtual machine"
    cpu = fields.get("model name") or " ".join(fields.get(k, "") for k in ("CPU implementer", "CPU part"))
    return {
        "host": platform.node(),
        "model": model or "unknown",
        "cpu": cpu,
        "id": hashlib.sha256((identity + hardware).encode()).hexdigest(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "os": read("/etc/os-release"),
        "libc": platform.libc_ver()[1],
        "cpus": sorted(os.sched_getaffinity(0)),
        "ram": read("/proc/meminfo").splitlines()[0],
        "governor": read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "cpu_quota": read("/sys/fs/cgroup/cpu.max"),
    }


def revision(ref):
    commit = output("git", "rev-parse", "--verify", "--end-of-options", (ref or "HEAD") + "^{commit}")
    dirty = not ref and bool(output("git", "status", "--porcelain"))
    changes = hashlib.sha256()
    if dirty:
        changes.update(subprocess.check_output(["git", "diff", "--binary", "HEAD"], cwd=ROOT))
        paths = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=ROOT)
        for name in paths.split(b"\0"):
            if name:
                changes.update(name + b"\0" + digest(ROOT / os.fsdecode(name)).encode())
    return {"commit": commit, "dirty": bool(dirty), "changes": changes.hexdigest() if dirty else None}


def build(work, commit, historical):
    source = ROOT
    target = ROOT / "target"
    if historical:
        source = work / "source"
        source.mkdir()
        archive = work / "source.tar"
        subprocess.run(["git", "archive", "-o", archive, commit], cwd=ROOT, check=True)
        subprocess.run(["tar", "-xmf", archive, "-C", source], check=True)
        target /= "benchmark-history"
    if os.getenv("CARGO_BUILD_TARGET"):
        raise ValueError("unset CARGO_BUILD_TARGET for native benchmarks")
    env = os.environ.copy()
    env.pop("AIDBG_BUILD_REVISION", None)
    if historical:
        env["AIDBG_BUILD_REVISION"] = commit
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--bins", "--target-dir", target],
        env=env,
        cwd=source,
        check=True,
    )
    for name in BINS:
        shutil.copy2(target / "release" / name, work / name)
    return output("rustc", "-Vv", cwd=source)


def fixtures(work, store, pinned=None):
    names = ("session", "D04")
    if pinned:
        if pinned["device"]["arch"] != platform.machine():
            raise ValueError("fixture architecture mismatch")
        hashes = {name: pinned["config"]["fixtures"][name] for name in names}
    else:
        for name, flags in (
            ("session", ["-gdwarf-4", "tests/session_fixture.c", "-ldl"]),
            ("D04", ["-g3", "tests/debug-cases/cases/D04.c"]),
        ):
            subprocess.run(
                ["gcc", "-O0", "-fno-omit-frame-pointer", "-pthread", *flags, "-o", work / name],
                cwd=ROOT,
                check=True,
            )
        hashes = {name: digest(work / name) for name in names}
    folder = store / "fixtures" / hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    folder.mkdir(parents=True, exist_ok=True)
    for name, sha in hashes.items():
        if not pinned and not (folder / name).exists():
            shutil.copy2(work / name, folder / name)
        if digest(folder / name) != sha:
            raise ValueError(f"fixture hash mismatch: {folder / name}")
    return folder, hashes


def summarize(rounds):
    values = defaultdict(list)

    def worker(name, record):
        if "elapsed_ns" in record:
            values[f"wait/{name}/{record['phase']}"].append(record["elapsed_ns"] / 1e6)
            return
        values[f"worker/{name}"].append(record["worker_ns"] / 1e6)
        for phase, ns in record["phases_ns"].items():
            values[f"phase/{name}/{phase}"].append(ns / 1e6)
        for counter, count in record["counts"].items():
            values[f"count/{name}/{counter}"].append(count)

    def memory(name, readings):
        for role, fields in readings.items():
            for field in ("peak_rss", "rss", "pss"):
                if field in fields:
                    values[f"MiB/{name}.{role}.{field}"].append(fields[field] / 1024)

    for row in rounds:
        prefix = "profile" if row["profile"] else "ms"
        for name, times in row["ms"].items():
            values[f"{prefix}/{name}"].extend(times)
        if not row["profile"]:
            memory("live", row["memory_kib"])
        for r in row["workers"]:
            worker(r["case"], r)
        for s in row["snapshots"]:
            name = f"snapshot.{s['symbol_mode']}.{s['kind']}"
            values[f"{prefix}/{name}"].append(s["client_ns"] / 1e6)
            if s["symbols_client_ns"] is not None:
                values[f"{prefix}/{name}.symbols"].append(s["symbols_client_ns"] / 1e6)
                values[f"{prefix}/{name}.total"].append(s["total_client_ns"] / 1e6)
            if row["profile"]:
                worker(name, s)
                if "symbol_timing" in s:
                    worker(name + ".symbols", s["symbol_timing"])
            else:
                memory(name, s["memory_kib"])
                for key in ("named_frames", "source_frames", "readable_variables", "resolved_frames"):
                    values[f"coverage/{name}.{key}"].append(s[key])

    return {
        key: {"n": len(v), "median": statistics.median(v), "p95": sorted(v)[math.ceil(len(v) * 0.95) - 1]}
        for key, v in sorted(values.items())
    }


# Local interactive latency limits in ms. Relative guards additionally catch
# slowdowns well below these ceilings.
def budget(name):
    if name in ("docs", "docs.text", "syscall_table", "status", "status.text", "script_wait", "reply_to_ask"):
        return 10
    if name in ("initialize", "connect", "ps", "elf_info", "script.simple", "inner.arm"):
        return 50
    if name.startswith("snapshot.deferred.") and name.count(".") == 2:
        return 30
    if name.startswith("snapshot."):
        return 1000 if ".cold" in name else 250
    if name in ("run", "run.steps", "run.steps.catch", "run.steps.full", "flow.run_to_hit", "flow.save_to_inspect"):
        return 1500
    if name.startswith(("core.", "types.", "inner.convert")):
        return 500
    return 200


def guarded(key):
    return key.startswith(("ms/", "coverage/")) or (
        key.startswith("MiB/") and key.endswith(".peak_rss") and ".target." not in key
    )


def incompatibility(old, new):
    for key in ("schema", "device", "config"):
        if old[key] != new[key]:
            return f"different {key}"
    return None


def sample_counts(report):
    return {k: v["n"] for k, v in report["summary"].items() if guarded(k)}


def evaluate(current, previous=None):
    if previous:
        problem = incompatibility(previous, current)
        if problem:
            raise ValueError("incomparable reports: " + problem)
        if sample_counts(previous) != sample_counts(current):
            raise ValueError("different benchmark metrics or sample counts")
    issues = {}
    for key, sample in current["summary"].items():
        if not guarded(key):
            continue
        unit, name = key.split("/", 1)
        errors = []
        base = previous["summary"][key] if previous else None
        for stat in ("median", "p95"):
            if stat == "p95" and (unit != "ms" or sample["n"] < 20):
                continue
            new = sample[stat]
            if unit == "ms":
                limit = budget(name) * (2 if stat == "p95" else 1)
                if new > limit:
                    errors.append(f"{stat} > {limit} ms")
            if base is None:
                continue
            old = base[stat]
            if unit == "coverage":
                if new < old:
                    errors.append("lower median coverage")
                continue
            if unit == "MiB":
                fraction, floor = 0.15, 4
            elif stat == "median":
                fraction, floor = 0.20, (0.1 if name.startswith("docs") else 0.5)
            else:
                fraction, floor = 0.40, 2
            if new - old > max(old * fraction, floor):
                errors.append(f"{stat} regression")
        if errors:
            issues[key] = ", ".join(errors)
    return issues


def verdict(issues, notes, has_base):
    if set(issues) - set(notes):
        return "FAIL"
    if notes:
        return "TRADEOFF"
    return "PASS" if has_base else "BASELINE"


def change(old, new):
    pct = f" ({(new / old - 1) * 100:+.1f}%)" if old else ""
    return f"{new - old:+.4f}" + pct


def render(report, base=None, detail=False):
    d = report["device"]
    lines = [
        f"# {report['verdict']} · {report['id']}",
        f"\n{d['host']} · {d['model']} · {d['cpu']} · {d['arch']} · {d['kernel']} · {d['id'][:16]}",
        f"\nCommit `{report['commit']}`" + (f" + dirty `{report['changes']}`" if report["dirty"] else ""),
        "\nBase " + (base["id"] if base else "— (absolute budgets only)"),
        (
            f"\nRelease · {report['config']['rounds']} benchmark rounds · {report['profiles']} profile rounds"
            f" · fixture set `{report['fixture_set']}`"
        ),
        "\nTimes in ms. Memory in MiB. Counts and coverage are unitless.",
        "\n| Metric | N | Median | P95 | Base N | Base median | Base P95 | Δ median | Δ P95 | Findings |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    if report.get("paired_with"):
        lines.insert(4, "\nAlternating rounds with " + report["paired_with"])
    summary = report["summary"]
    previous = base["summary"] if base else {}

    def order(key):
        return key not in report["issues"], not key.startswith("ms/"), key

    for key in sorted(summary.keys() | previous.keys(), key=order):
        if not detail and not (key.startswith("ms/") or key in report["issues"]):
            continue
        old, new = previous.get(key), summary.get(key)
        fields = [key]
        for item in (new, old):
            fields.append(str(item["n"]) if item else "—")
            fields.extend(f"{item[k]:.4f}" if item else "—" for k in ("median", "p95"))
        fields.extend(change(old[k], new[k]) if old and new else "—" for k in ("median", "p95"))
        fields.append(report["issues"].get(key, ""))
        lines.append("| " + " | ".join(fields) + " |")
    for key, reason in report["notes"].items():
        lines.append(f"\nTradeoff for `{key}` — {reason}")
    return "\n".join(lines) + "\n"


def history(store):
    for path in sorted(store.glob("*/report.json"), reverse=True):
        yield json.loads(path.read_text())


def lookup(store, selector):
    path = Path(selector)
    if path.is_file():
        return json.loads(path.read_text())
    matches = [r for r in history(store) if r["id"] == selector or r["commit"].startswith(selector)]
    if len(matches) != 1:
        raise ValueError(f"{len(matches)} matching runs for {selector}. Use list and select a run ID.")
    return matches[0]


def baseline(store, report):
    for old in history(store):
        if old["dirty"] or old["verdict"] not in ("PASS", "BASELINE"):
            continue
        if incompatibility(old, report) is None:
            return old
    return None


def assess(report, base, notes):
    if base and "summary" not in base:
        raise ValueError("incomplete baseline")
    issues = evaluate(report, base)
    if set(notes) - set(issues):
        raise ValueError("tradeoff requires a flagged metric: " + ", ".join(sorted(set(notes) - set(issues))))
    report.update(
        issues=issues,
        notes=notes,
        base=base["id"] if base else None,
        verdict=verdict(issues, notes, bool(base)),
    )


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
    temp.replace(path)


def metadata(args, work, rev, rustc, targets, hashes, pinned):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run_id = f"{stamp}-{rev['commit'][:12]}" + ("-dirty" if rev["dirty"] else "")
    config = {
        "fixtures": hashes,
        "rounds": args.rounds,
        "rustc": rustc,
        "gcc": output("gcc", "--version").splitlines()[0],
        "python": platform.python_version(),
        "build": "release",
        "transport": "local unix socket, MCP structured + text",
        "flags": {
            k: v
            for k, v in os.environ.items()
            if k.endswith("RUSTFLAGS") or k.startswith("CARGO_PROFILE_RELEASE_")
        },
        "suite": {
            f: digest(ROOT / "tests" / f)
            for f in ("benchmark_cases.py", "session.py", "snapshot_timing.py", "server_fixture.py")
        },
    }
    return dict(
        schema=1,
        id=run_id,
        **rev,
        device=device(),
        config=config,
        binaries={name: digest(work / name) for name in BINS},
        fixture_set=targets.name,
        fixtures_from=pinned["id"] if pinned else None,
        tool=digest(Path(__file__)),
        profiles=args.profiles,
        load_before=os.getloadavg(),
        verdict="ERROR",
    )


def record(args, builds):
    store = args.store.resolve()
    pinned = lookup(store, args.fixtures) if args.fixtures else None
    targets, hashes = fixtures(builds[0][0], store, pinned)
    reports = [metadata(args, *build, targets, hashes, pinned) for build in builds]
    paired = len(reports) == 2
    if paired:
        problem = incompatibility(*reports)
        if problem:
            raise ValueError("incomparable builds: " + problem)
        for i, report in enumerate(reports):
            report["paired_with"] = reports[1 - i]["id"]
    folders = [store / r["id"] for r in reports]
    for folder in folders:
        folder.mkdir()
        print(f"Recording {folder}", flush=True)
    try:
        for profile, n in ((False, args.rounds), (True, args.profiles)):
            for i in range(1, n + 1):
                print(f"{'profile' if profile else 'benchmark'} {i}/{n}", flush=True)
                order = range(len(builds))
                for j in order if i % 2 else reversed(order):
                    row = collect(builds[j][0], targets, i, profile)
                    with (folders[j] / "samples.jsonl").open("a") as stream:
                        stream.write(json.dumps(row, allow_nan=False) + "\n")
        for folder, report in zip(folders, reports):
            with (folder / "samples.jsonl").open() as stream:
                report.update(load_after=os.getloadavg(), summary=summarize(map(json.loads, stream)))
        base = None
        if not paired:
            base = lookup(store, args.base) if args.base else baseline(store, reports[0])
            if base is None:
                if args.require_base:
                    raise ValueError("no compatible clean baseline. Remeasure one with run --ref")
                print("No compatible, passing clean baseline. Checking absolute budgets only.")
        for folder, report in zip(folders, reports):
            assess(report, base, {})
            (folder / "report.md").write_text(render(report, base, True))
            print(render(report, base))
            base = report
    except (Exception, KeyboardInterrupt) as exc:
        for report in reports:
            report.update(verdict="ERROR", error=repr(exc))
        raise
    finally:
        for folder, report in zip(folders, reports):
            save(folder / "report.json", report)
    return int(reports[-1]["verdict"] == "FAIL")


def run(args):
    if not __debug__:
        raise ValueError("run without -O so workload checks are enabled")
    if args.rounds < 3 or args.profiles < 0:
        raise ValueError("need at least 3 benchmark rounds and a nonnegative profile count")
    refs = [args.against, args.ref] if args.against else [args.ref]
    with tempfile.TemporaryDirectory(prefix="aidbg-bench-") as tmp:
        builds = []
        for i, ref in enumerate(refs):
            work = Path(tmp) / str(i)
            work.mkdir()
            rev = revision(ref)
            rustc = build(work, rev["commit"], bool(ref))
            if rev != revision(ref):
                raise ValueError("source changed during build")
            builds.append((work, rev, rustc))
        return record(args, builds)


def compare(args):
    base, report = (lookup(args.store, s) for s in (args.base, args.current))
    if any("summary" not in r for r in (report, base)):
        raise ValueError("incomplete measurement")
    notes = {}
    for item in args.tradeoff:
        key, _, reason = item.partition("=")
        if not reason.strip() or key in notes:
            raise ValueError("each tradeoff needs a unique metric and a nonempty explanation")
        notes[key] = reason.strip()
    assess(report, base, notes)
    print(render(report, base, args.detail), end="")
    if notes:
        # Acknowledgements apply to this pair only. Never rewrite a failed run.
        folder = args.store / "reviews"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        path = folder / (stamp + ".md")
        path.write_text(render(report, base, True))
        print(f"Saved {path}")
    return int(report["verdict"] == "FAIL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    commands = parser.add_subparsers(dest="command", required=True)
    test = commands.add_parser("run", help="build and measure HEAD or a trusted local revision")
    test.add_argument("--ref", help="build a clean revision in an isolated directory")
    test.add_argument("--fixtures", help="reuse the exact local fixture binaries of a trusted report")
    reference = test.add_mutually_exclusive_group()
    reference.add_argument(
        "--against", help="rebuild a trusted revision and alternate both builds each round"
    )
    reference.add_argument("--base", help="run ID, unique commit prefix or report.json")
    test.add_argument("--require-base", action="store_true", help="fail when no compatible baseline exists")
    test.add_argument("--rounds", type=int, default=10)
    test.add_argument("--profiles", type=int, default=3)
    commands.add_parser("list")
    show = commands.add_parser("show")
    show.add_argument("current")
    diff = commands.add_parser("compare")
    diff.add_argument("base")
    diff.add_argument("current")
    diff.add_argument("--detail", action="store_true")
    diff.add_argument("--tradeoff", action="append", default=[], metavar="METRIC=REASON")
    args = parser.parse_args()
    if args.command == "run":
        return run(args)
    if args.command == "compare":
        return compare(args)
    if args.command == "show":
        r = lookup(args.store, args.current)
        folder = Path(args.current).parent if Path(args.current).is_file() else args.store / r["id"]
        print(r["error"] if r["verdict"] == "ERROR" else (folder / "report.md").read_text())
    else:
        for r in history(args.store):
            d = r["device"]
            print(
                r["id"],
                r["verdict"],
                d["host"],
                d["cpu"],
                d["id"][:16],
                f"n={r['config']['rounds']} base={r.get('base')}",
            )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, AssertionError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"benchmark: {exc}")
