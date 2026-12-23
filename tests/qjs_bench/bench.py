#!/usr/bin/env python3
"""Compare two local aidbg builds on the M02 memcached fixture."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import platform
import re
import statistics
import struct
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
sys.path.insert(0, str(TESTS))
from session import Client, wait_for_socket

CASES = json.loads((HERE / "cases.json").read_text())
READS = dict(empty=0, counter=0, ptr=257, fmt=582, full=2118, console=0)
# Additional allocation probes are independent of the historical workload.
PROBES = dict(
    noop='"I know this is a no-op script"; void 0;',
    pause="await dbg.withPauseAll(ts => { void ts.length; });",
    first="await dbg.withPauseAll(ts => { void ts[0].tid; });",
    all="await dbg.withPauseAll(ts => { for (const t of ts) void t.tid; });",
    methods="await dbg.withPauseAll(ts => { for (const t of ts) void t.readRegisters; });",
)
CAPACITY = 1 << 20
ENTRY = struct.Struct("<QQQ")
HEADER = struct.Struct("<QQ")
COLUMNS = "commit run case sample reads threads max_stop_ms rpc_ms".split()


def validate(case, reply):
    assert reply["result"]["status"] == "completed", reply
    assert not reply["paused_threads"] and not reply.get("output_dropped"), reply
    output = [row["value"] for row in reply["output"]]
    assert not any(row["kind"] == "script_error" or "Error:" in str(row) for row in output), output
    if case in ("fmt", "full"):
        assert sum(row["text"].count("rbytes=") for row in output if row["kind"] == "fmt") == 10
    if case == "console":
        values = [row["values"] for row in output if row["kind"] == "console"]
        assert values == [[dict(i=i, name="sample", values=[i, i+1, i+2])] for i in range(32)]


# Counts in archived results track the scalar reader. A split scan uses
# two independent command batches. The original DS command uses one.
PLANS = {
    "ptr": ({8:1, 2048:1}, []),
    "fmt": ({4:40, 8:31, 2048:1}, [7]*10),
    "full": ({4:40, 8:32, 4096:2}, [7]*10),
    "single": ({4:40, 8:31, 8192:1}, [7]*10),
}


def planned(binary):
    version = sp.check_output([binary, "--version"], text=True)
    match = re.search(r"(\d+)\.(\d+)\.", version)
    assert match, version
    return tuple(map(int, match.groups())) >= (0, 29)


def audited(records, requests, plans=False):
    calls, observations = {}, {}
    for record in records:
        kind, data = record["kind"], record["data"]
        if kind == "gap":
            raise ValueError(f"audit gap {data}, discard this run")
        if kind == "dispatch" and data["rpc_id"] in requests:
            rpc = data["rpc_id"]
            calls[data["call"]] = rpc
            observations[rpc] = [Counter(), {}, {}, []]
        if kind != "engine" or data["call"] not in calls:
            continue
        obs = observations[calls[data["call"]]]
        if data["event"] == "memory":
            obs[0][data["length"]] += 1
        if data["event"] == "read_vector":
            obs[3].append(data["ranges"])
        if data["event"] == "thread":
            tid, start, stop = data["tid"], obs[1], obs[2]
            if data["state"] == "stopped":
                assert tid not in start and tid not in stop
                start[tid] = data["us"]
            elif data["state"] == "resumed":
                stop[tid] = (data["us"] - start.pop(tid)) / 1000
    for rpc, (case, n, wall) in requests.items():
        sizes, active, stops, vectors = observations[rpc]
        reads = sum(sizes.values())
        assert not active and len(stops) == 14 and min(stops.values()) >= 0, (case, n, stops)
        if plans and case in PLANS:
            assert (sizes, vectors) == PLANS[case], (case, n, sizes, vectors)
        else:
            expected = READS["full" if case == "single" else case]
            assert reads == expected and not vectors, (case, n, sizes, vectors)
        yield [case, n, reads, len(stops), max(stops.values()), wall]


def allocations(binary, raw, rounds):
    # Symbolize the unique call sites after the workload, outside the measured window.
    pcs = sorted({pc for pc, _, k in ENTRY.iter_unpack(raw) if k in (1, 2)})
    lines = sp.check_output(["addr2line", "-afie", binary, *map(hex, pcs)], text=True)
    js = set()
    for line in lines.splitlines():
        if line.startswith("0x"):
            pc = int(line, 16)
        elif "/quickjs.c:" in line:
            js.add(pc)
    if not js:
        raise ValueError("QuickJS call sites missing, check counter linkage and debug symbols")
    counts = dict(alloc=0, realloc=0, free=0, KiB=0, quickjs=0, one_byte=0)
    for pc, size, kind in ENTRY.iter_unpack(raw):
        if kind in (1, 2):
            counts["alloc"] += 1
            counts["KiB"] += size / 1024
            counts["quickjs"] += pc in js
            counts["one_byte"] += size == 1
        elif kind == 3:
            counts["realloc"] += 1
        elif kind == 4:
            counts["free"] += 1
    return {k: v / rounds for k, v in counts.items()}


def stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=10)
    except sp.TimeoutExpired:
        process.kill()
        process.wait()
        raise


def fixture(stack, args, label, server):
    log = args.out / f"{label}.watch"
    watch = sp.Popen([sys.executable, TESTS/"real-projects/live/run.py", args.cache, "M02", "--serve"],
                     stdout=stack.enter_context(log.open("w")), stderr=sp.STDOUT,
                     env={**os.environ, "AIDBG_TRACER_PID": str(server.pid)})
    stack.callback(stop, watch)
    for _ in range(300):
        ready = re.search(r"^READY (.*TASK.txt)$", log.read_text(), re.M)
        if ready:
            return watch, int(re.search(r'"cache": (\d+)', Path(ready[1]).read_text())[1])
        if watch.poll() is not None:
            break
        time.sleep(.05)
    raise RuntimeError(log.read_text())


def connect(stack, binary, sock, audit):
    client = Client.__new__(Client)
    client.counter = 0
    client.process = sp.Popen([binary, "mcp"] + (["--audit-log", audit] if audit else []),
                              stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
    stack.callback(stop, client.process)
    stack.callback(client.close)
    client.rpc("initialize", protocolVersion="2024-11-05", capabilities={},
               clientInfo={"name": "replay", "version": "1"})
    client.write({"jsonrpc":"2.0", "method":"notifications/initialized"})
    reply = client.rpc("tools/call", name="connect", arguments={
        "socket":str(sock), "session":os.urandom(24).hex(), "new_session":True})
    assert not reply.get("isError"), reply
    return client


def run(args, build, label, cases, heap=False):
    print(label, *cases, flush=True)
    rounds = args.heap_rounds if heap else args.rounds
    binary = build / ("aidbg-server-alloc" if heap else "aidbg-server")
    requests, cpu, captures = {}, {}, {}
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        sock, audit = root/"sock", root/"audit"
        env = {**os.environ, "DEBUGINFOD_URLS":""}
        env.pop("AIDBG_ALLOC_FILE", None)
        with ExitStack() as stack:
            if heap:
                f = stack.enter_context((root/"counts").open("w+b"))
                f.truncate(HEADER.size + ENTRY.size * CAPACITY)
                buf = stack.enter_context(mmap.mmap(f.fileno(), 0))
                env["AIDBG_ALLOC_FILE"] = f.name
            server = sp.Popen([binary, "--socket", sock, "--state-dir", root/"state"], env=env,
                              stdout=stack.enter_context((args.out/f"{label}.server").open("w")),
                              stderr=sp.STDOUT)
            stack.callback(stop, server)
            wait_for_socket(server, str(sock))
            watch, pid = fixture(stack, args, label, server)
            client = connect(stack, args.client, sock, None if heap else audit)
            client.tool("attach", pid=pid, scratchpad=False)
            stack.callback(client.script, "await dbg.detach()", result_wait_ms=5000)
            client.tool("gdb", command="p conns[0]; ptype struct conn; ptype LIBEVENT_THREAD")
            tid = int(re.search(r"TracerPid:\s+(\d+)", Path(f"/proc/{pid}/status").read_text())[1])
            sched = Path(f"/proc/{server.pid}/task/{tid}/schedstat")
            assert sched.exists()
            for case, src in cases.items():
                def call():
                    assert watch.poll() is None
                    start = time.perf_counter_ns()
                    reply = client.tool("script_run", src=src, result_wait_ms=5000)
                    elapsed = (time.perf_counter_ns() - start) / 1e6
                    validate(case, reply)
                    return elapsed

                call()
                time.sleep(.1)
                start = int(sched.read_text().split()[0])
                if heap:
                    HEADER.pack_into(buf, 0, tid, 0)
                for i in range(rounds):
                    wall = call()
                    requests[client.counter] = (case, i, wall)
                    time.sleep(.11 if case == "full" and not heap else
                               .022 if case in ("fmt", "full") else .009)
                if heap:
                    struct.pack_into("<Q", buf, 0, 0)
                    count = HEADER.unpack_from(buf)[1]
                    assert 0 < count < CAPACITY, (case, count)
                    captures[case] = buf[HEADER.size:HEADER.size + count*ENTRY.size]
                cpu[case] = (int(sched.read_text().split()[0]) - start) / 1e6 / rounds
        assert watch.returncode == 0 and "PASS max response gaps" in (args.out/f"{label}.watch").read_text()
        if heap:
            result = {}
            for case, raw in captures.items():
                (args.out/f"{label}-{case}.bin").write_bytes(raw)
                result[case] = allocations(binary, raw, rounds)
            return result
        with audit.open() as stream:
            return list(audited(map(json.loads, stream), requests, planned(binary))), cpu


def timing(rows, cpu, rounds):
    result = {}
    for case in READS:
        samples = [r for r in rows if r[0] == case]
        assert len(samples) == 2 * rounds and len(cpu[case]) == 2
        metrics = {}
        for name, col in [("pause", 4), ("wall", 5)]:
            values = sorted(row[col] for row in samples)
            metrics[name] = statistics.median(values)
            metrics[name+"95"] = values[math.ceil(len(values)*.95)-1]
        metrics["cpu"] = statistics.mean(cpu[case])
        result[case] = metrics
    return result


def compare(before, after):
    result = {}
    for section, cases in before.items():
        result[section] = {}
        for case, metrics in cases.items():
            row = {k: [v, after[section][case][k]] for k, v in metrics.items()}
            result[section][case] = row
            print(section, case, *(f"{k} {a:.3f} → {b:.3f} ({(b/a-1)*100:+.1f}%)" if a
                                  else f"{k} {a} → {b}" for k, (a,b) in row.items()))
    return result


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("out", type=Path, help="new results directory")
    parser.add_argument("--client", type=Path, help="one MCP client for both builds (default after/aidbg)")
    parser.add_argument("--rounds", type=int, default=50)
    parser.add_argument("--heap-rounds", type=int, default=18)
    parser.add_argument("--mode", choices=["both","timing","heap","probes"], default="both")
    args = parser.parse_args()
    if not __debug__ or min(args.rounds, args.heap_rounds) < 1:
        parser.error("use Python without -O and positive sample counts")
    args.client = args.client or args.after/"aidbg"
    builds = [args.before, args.after]
    commits = [(b/"revision").read_text().strip() for b in builds]
    binaries = ["aidbg-server"] if args.mode == "timing" else ["aidbg-server-alloc"]
    if args.mode == "both":
        binaries.append("aidbg-server")
    encoding = [(b/"encoding").read_text().strip() if (b/"encoding").exists() else "default" for b in builds]
    meta = dict(commits=commits, encoding=encoding, platform=platform.platform(), mode=args.mode, rounds=args.rounds,
                heap_rounds=args.heap_rounds, client=sha(args.client), cases=sha(HERE/"cases.json"),
                binaries=[{name:sha(b/name) for name in binaries} for b in builds])
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out/"manifest.json").write_text(json.dumps(meta, indent=2)+"\n")
    results = [{}, {}]
    if args.mode in ("both", "timing"):
        samples = [[], []]
        cpu = [{k:[] for k in READS} for _ in builds]
        with (args.out/"samples.csv").open("w", newline="") as f:
            writer = csv.writer(f, lineterminator="\n")
            writer.writerow(COLUMNS)
            # Keep the high-volume 1024-slot audit in separate sessions.
            for full in [False, True]:
                cases = {k:CASES[k] for k in READS if (k == "full") == full}
                for side, label in [(0,"before1"), (1,"after1"), (1,"after2"), (0,"before2")]:
                    rows, usage = run(args, builds[side], label + ("-full" if full else ""), cases)
                    samples[side].extend(rows)
                    writer.writerows([commits[side], label, *r] for r in rows)
                    for k, v in usage.items():
                        cpu[side][k].append(v)
            for i in range(2):
                results[i]["timing"] = timing(samples[i], cpu[i], args.rounds)
        (args.out/"cpu.json").write_text(json.dumps(cpu, indent=2)+"\n")
    if args.mode != "timing":
        cases = PROBES if args.mode == "probes" else CASES
        for i, label in enumerate(["before", "after"]):
            results[i]["heap"] = run(args, builds[i], label+"-heap", cases, heap=True)
    (args.out/"summary.json").write_text(json.dumps(compare(*results), indent=2)+"\n")


if __name__ == "__main__":
    main()
