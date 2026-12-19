"""Run with python3 hot_probe.py CACHE BIN_DIR after building the live M02 kit."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from run import Lab, CASES

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from session import Client, logs, wait_for_socket


def check(client, lab):
    def text(name, **args):
        result = client.rpc("tools/call", name=name, arguments=args)
        assert not result.get("isError"), result
        return result["content"][0]["text"]

    work = CASES["M02"](lab)
    lab.stack.callback(work.close)
    next(work)
    client.tool("attach", pid=lab.pids["cache"])
    # Replay the two mistakes from the live model run. The inner Promise
    # outlives the callback and a JS flag does not unregister the breakpoint.
    bad = client.script("""
        const done = createCompletion();
        let removed = false;
        const bp = dbg.softwareBreakpoint("process_command_ascii", hit => {
            if (removed) return;
            removed = true;
            (async () => {
                try { await hit.thread.finish(); }
                catch (e) { console.log(String(e)); }
                finally { done.complete(); }
            })();
        });
        try { if (!await done.wait(3000)) throw Error("missing hit"); }
        finally { if (!removed) bp.remove(); }
    """, result_wait_ms=5000)
    assert "callback ended before step completed" in str(logs(bad)), bad
    deadline = time.monotonic() + 8
    while True:
        lab.check()
        status = text("status")
        hits = re.search(r"(\d+) hits across (\d+) threads", status)
        if hits and int(hits[1]) >= 100 and int(hits[2]) == 8:
            break
        assert time.monotonic() < deadline, status[:1000]
        time.sleep(.1)
    assert status.count("reported: breakpoint") == 1 and "truncated" not in status, status
    cleared = text("gdb", command="clear process_command_ascii; info breakpoints")
    assert "Target:" in cleared and " enabled " not in cleared and "truncated" not in cleared, cleared
    next(work)
    good = client.script("""
        const done = createCompletion();
        let calls = 0;
        const bp = dbg.softwareBreakpointOnce("process_command_ascii", async hit => {
            ++calls;
            if (hit.breakpoint.listLocationsNow().length) throw Error("probe still armed");
            await hit.thread.finish();
            console.log((await hit.thread.backtrace(1))[0].symbol);
            done.complete();
        });
        try { if (!await done.wait(3000)) throw Error("missing return"); }
        finally { bp.remove(); }
        await sleep(300);
        console.log(calls);
    """, result_wait_ms=5000)
    assert logs(good)[-1] == [1] and not good["paused_threads"], good
    assert " enabled " not in text("gdb", command="info breakpoints")
    next(work)
    client.tool("gdb", command="detach")
    next(work)
    lab.finish()
    print(f"PASS {hits[0]}, clear visible, Once fired once, service still responding after detach")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("bins", type=Path)
    args = parser.parse_args()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="hot-probe-")))
        sock = str(root / "aidbg.sock")
        server = stack.enter_context(subprocess.Popen([args.bins/"aidbg-server", "--socket", sock,
                                                       "--state-dir", root/"state"]))
        stack.callback(server.terminate)
        wait_for_socket(server, Path(sock))
        client = Client(str(args.bins/"aidbg"), sock, os.urandom(24).hex())
        stack.callback(client.close)
        with patch.dict(os.environ, AIDBG_TRACER_PID=str(server.pid)):
            lab = Lab(argparse.Namespace(case="M02", cache=args.cache, control=False), root, stack)
        lab.start()
        check(client, lab)
