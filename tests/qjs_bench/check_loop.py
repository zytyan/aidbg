"""Verify timeout cleanup and replay the unmodified M02 scan on a fresh fixture."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

import bench
from session import logs

# Original v0.28.0 DeepSeek Flash script. Keep the single 1024-slot command.
SCAN = r"""const out = await dbg.withPauseAll(async () => {
  const r = await fmt.gdb('set $i=0; while $i<1024; set $c=conns[$i]; if $c != 0; printf "fd=%d state=%d rbytes=%d rsize=%d rcurr=%p rbuf=%p resp_head=%p sfd=%d\\n", $i, $c->state, $c->rbytes, $c->rsize, $c->rcurr, $c->rbuf, $c->resp_head, $c->sfd; end; set $i=$i+1; end');
  const t = await fmt.gdb('ptype LIBEVENT_THREAD');
  return r + "\n---THREAD---\n" + t;
});
console.log(out);"""
INFINITE = """await dbg.withPauseAll(async () => { await fmt.gdb("while 1; end"); });"""


def check(args):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        args.out = root = Path(tmp)
        sock, audit = root/"sock", root/"audit"
        server = subprocess.Popen([args.server, "--socket", sock, "--state-dir", root/"state"],
                                  env={**os.environ, "DEBUGINFOD_URLS": ""})
        stack.callback(bench.stop, server)
        bench.wait_for_socket(server, str(sock))
        watch, pid = bench.fixture(stack, args, "loop", server)
        c = bench.connect(stack, args.client, sock, audit)
        c.tool("attach", pid=pid)
        stack.callback(c.script, "await dbg.detach()", result_wait_ms=5000)
        c.tool("gdb", command="p conns; ptype conn; ptype stats")
        requests = {}
        # Reuse the audit expectations of a complete scan and a memory-free loop.
        for n in range(22):
            timeout = n == 0
            start = time.perf_counter_ns()
            reply = c.tool("script_run", src=INFINITE if timeout else SCAN, result_wait_ms=5000)
            wall = (time.perf_counter_ns() - start) / 1e6
            requests[c.counter] = ("empty" if timeout else "single", n, wall)
            assert not reply["paused_threads"] and watch.poll() is None, reply
            if timeout:
                errors = [r["value"]["message"] for r in reply["output"] if r["value"]["kind"] == "script_error"]
                assert len(errors) == 1 and "loop budget exceeded (250 ms)" in errors[0], reply
            else:
                bench.validate("full", reply)
                fields, marker, thread = logs(reply)[0][0].partition("---THREAD---")
                assert marker and fields.count("rbytes=") == 10 and "struct" in thread, reply
                last = c.tool("gdb", command="p $i")
                assert last["output"][-1]["value"]["text"] == "1024", last
            time.sleep(.13)
        stack.close()
        progress = (root/"loop.watch").read_text()
        assert watch.returncode == 0 and "PASS max response gaps" in progress, progress
        with audit.open() as f:
            rows = list(bench.audited(map(json.loads, f), requests, bench.planned(args.server)))
        assert rows[0][4] >= 250, rows[0]
        pauses = sorted(r[4] for r in rows[2:])
        print(f"Timeout {rows[0][4]:.3f} ms, 21/21 scans complete, first {rows[1][4]:.3f} ms, "
              f"remaining median {statistics.median(pauses):.3f} ms, P95 {pauses[18]:.3f} ms, max {max(pauses):.3f} ms")
        print(progress.splitlines()[-1])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cache", "client", "server"):
        parser.add_argument(name, type=Path)
    check(parser.parse_args())
