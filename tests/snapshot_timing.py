#!/usr/bin/env python3
"""Collect cold, warm and cross-target D04 snapshot samples as JSON Lines."""

import argparse
import json
import math
import statistics
import os
import platform
import signal
from pathlib import Path
import subprocess
import tempfile
import time

from server_fixture import wait_for_socket
from session import Client, assert_raw_snapshot, assert_resolved_capture

PREFIX = "aidbg snapshot timing "


def run_target(client, fixture):
    pid = client.tool("run", path=str(fixture), pause=False)["result"]["pid"]
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if "Threads: 3" in client.tool("status")["result"]:
            time.sleep(0.05)
            return pid
        time.sleep(0.01)
    raise RuntimeError(f"D04 did not start both workers (PID {pid})")


def memory_kib(pid):
    result = {}
    for file, fields in [("status", {"VmHWM": "peak_rss"}), ("smaps_rollup", {"Pss": "pss", "Rss": "rss"})]:
        try:
            for line in Path(f"/proc/{pid}/{file}").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in fields:
                    result[fields[key]] = int(value.split()[0])
        except OSError as error:
            result[file + "_error"] = str(error)
    return result


def snapshot(client, round_number, kind, symbols):
    start = time.monotonic_ns()
    reply = client.web_snapshot(**({"danger_resolve_symbols_while_paused": True} if symbols == "sync" else {}))
    received = time.monotonic_ns()
    captured = reply["result"]
    assert not reply["paused_threads"], reply
    assert captured["threadCount"] == len(captured["threads"]) == 3, captured.get("incomplete")
    symbols_ns = None
    if symbols == "deferred":
        snapshot_id = captured["snapshotId"]
        lookup_start = time.monotonic_ns()
        reply = client.web_snapshot(snapshot_id=snapshot_id)
        finished = time.monotonic_ns()
        symbols_ns = finished - lookup_start
        result = reply["result"]
        assert not reply["paused_threads"], reply
        assert_raw_snapshot(captured)
        assert_resolved_capture(captured, result)
    else:
        finished = received
        result = captured
        assert result["symbolStatus"] == "synchronized"
    assert "State: running" in client.tool("status")["result"]
    frames = [f for thread in result["threads"] for f in thread["frames"]]
    assert {"refresh", "reconcile"} <= {f.get("symbol") for f in frames}, result.get("incomplete")
    return {"round": round_number, "kind": kind, "symbol_mode": symbols,
            "client_ns": received - start, "symbols_client_ns": symbols_ns, "total_client_ns": finished - start,
            "threads": len(captured["threads"]), "frames": sum(len(t["frames"]) for t in captured["threads"]),
            "resolved_frames": len(frames), "named_frames": sum(bool(f.get("symbol")) for f in frames),
            "readable_variables": sum(len(frame.get(key) or {}) for frame in frames
                                      for key in ("locals", "parameters")),
            "source_frames": sum(bool(frame.get("file")) and frame.get("line") is not None
                                 for frame in frames),
            "capture_partial_stages": sorted({row["stage"] for row in captured.get("incomplete", [])}),
            "partial_stages": sorted({row["stage"] for row in result.get("incomplete", [])})}


def run_round(args, round_number, mode, symbols, *, emit=True):
    timing = mode != "0"
    with tempfile.TemporaryDirectory(prefix="aidbg-timing-") as directory:
        work = Path(directory)
        socket = work / "server.sock"
        log = work / "stderr"
        env = {**os.environ, "AIDBG_SNAPSHOT_TIMING": mode, "AIDBG_REQUEST_TIMING": "0"}
        with log.open("w") as output, subprocess.Popen(
            [args.server, "--state-dir", work, "--socket", socket], env=env, stderr=output
        ) as daemon:
            try:
                wait_for_socket(daemon, socket, timeout=2)
                client = Client(args.client, str(socket), "snapshot-timing-session-000001", web=True)
                try:
                    def release():
                        fd=os.pidfd_open(pid)
                        try:
                            client.gdb("detach")
                            signal.pidfd_send_signal(fd,signal.SIGKILL)
                        finally:
                            os.close(fd)
                    pid = run_target(client, args.fixture)
                    def sample(kind):
                        row = snapshot(client, round_number, kind, symbols)
                        row["memory_kib"] = {role: memory_kib(process) for role, process in
                                             [("server", daemon.pid), ("client", client.process.pid), ("target", pid)]}
                        return row
                    rows = [sample("cold")]
                    rows.extend(sample("warm") for _ in range(4))
                    release()
                    pid = run_target(client, args.fixture)
                    rows.append(sample("new_target"))
                    release()
                finally:
                    client.close()
            finally:
                daemon.terminate()
                daemon.wait(timeout=5)
        reports = [json.loads(line[len(PREFIX):]) for line in log.read_text().splitlines()
                   if line.startswith(PREFIX)]
        records_per_sample = 2 if symbols == "deferred" else 1
        assert len(reports) == (len(rows) * records_per_sample if timing else 0), log.read_text()
        for index, row in enumerate(rows):
            if timing:
                capture = reports[index * records_per_sample]
                records = reports[index * records_per_sample:(index + 1) * records_per_sample]
                for report in records:
                    assert report["baseline"] == (mode == "baseline")
                    assert report["scope_baseline"] == (mode in {"baseline", "scope-baseline"})
                    assert sum(report["phases_ns"].values()) == report["worker_ns"]
                assert capture["details"]["restore_ok"]
                assert capture["details"]["stopped_before"] == capture["details"]["stopped_after"]
                row.update(capture)
                if symbols == "deferred":
                    forbidden = {"elf_image", "elf_names", "dwarf_lines", "dwarf_inline", "variables", "dwarf_sections"}
                    assert not (forbidden & capture["phases_ns"].keys()), capture
                    row["symbol_timing"] = records[1]
            if emit:
                print(json.dumps({"timing": timing, "mode": mode, **row}), flush=True)
        return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("client", "server", "fixture"):
        parser.add_argument(name, type=lambda path: Path(path).resolve())
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--control-rounds", type=int, default=3)
    parser.add_argument("--baseline-rounds", type=int, default=0)
    parser.add_argument("--scope-baseline-rounds", type=int, default=0)
    parser.add_argument("--symbol-mode", choices=("both", "deferred", "sync"), default="both",
                        help="Use a separate fresh daemon for each symbol mode in every round.")
    args = parser.parse_args()
    rounds = max(args.rounds, args.control_rounds, args.baseline_rounds, args.scope_baseline_rounds)
    samples = {}
    symbol_modes = ("deferred", "sync") if args.symbol_mode == "both" else (args.symbol_mode,)
    for index in range(rounds):
        # Alternate launch order across rounds to reduce ordering bias on shared hosts.
        for symbols in symbol_modes[::1 if index % 2 == 0 else -1]:
            for mode, count in [("1", args.rounds), ("baseline", args.baseline_rounds),
                                ("scope-baseline", args.scope_baseline_rounds), ("0", args.control_rounds)]:
                if index >= count:
                    continue
                for row in run_round(args, index + 1, mode, symbols):
                    samples.setdefault((mode, symbols, row["kind"]), []).append(row)

    for (mode, symbols, kind), rows in samples.items():
        summary = {"summary": True, "mode": mode, "symbol_mode": symbols, "kind": kind,
                   "samples": len(rows), "fixture": str(args.fixture), "server": str(args.server),
                   "client": str(args.client), "arch": platform.machine(), "kernel": platform.release()}
        for field in ("client_ns", "symbols_client_ns", "total_client_ns"):
            times = sorted(row[field] for row in rows if row[field] is not None)
            if times:
                stem = field.removesuffix("_ns")
                summary[stem + "_median_ns"] = statistics.median(times)
                summary[stem + "_p95_ns"] = times[math.ceil(.95 * len(times)) - 1]
        print(json.dumps(summary))


if __name__ == "__main__":
    main()
