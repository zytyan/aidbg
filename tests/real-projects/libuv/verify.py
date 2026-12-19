#!/usr/bin/env python3
"""Verify cross-module DWARF from a late stop inside the libuv fixture's wait."""

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from server_fixture import wait_for_socket
from session import Client, logs

PROBE = """
const loop = await dbg.requireSymbol("service_loop");
const callback = await dbg.requireSymbol("consume");
const timer = await dbg.requireSymbol("ready");
const loopType = !!(await m.typeOfVar("service_loop"));
console.log(dbg.stringify(await dbg.thread(dbg.pid).withPauseThis(async thread => {
    const frames = await thread.backtrace(10);
    const lookup = async (expr:string) => (await thread.eval(expr)).value;
    return {
        frames:frames.map(f => f.symbol), loop:loop.address, loopType,
        active:String(await lookup("service_loop.active_handles")),
        asyncLoop:String(await lookup("notifications.loop")),
        asyncCallback:String(await lookup("notifications.async_cb")),
        timerCallback:String(await lookup("startup.timer_cb")),
        callback:callback.address,timer:timer.address
    };
})));
"""


def verify(bin_dir, service):
    with tempfile.TemporaryDirectory() as tmp:
        sock = Path(tmp) / "debug.sock"
        server = subprocess.Popen(
            [bin_dir / "aidbg-server", "--socket", sock, "--state-dir", tmp]
        )
        client, pidfd = None, None
        try:
            wait_for_socket(server, sock)
            client = Client(str(bin_dir / "aidbg"), str(sock), os.urandom(20).hex())
            pid = client.tool("run", path=str(service), arg=["B"], pause=False)["result"]["pid"]
            pidfd = os.pidfd_open(pid)
            for _ in range(200):
                if "ep" in Path(f"/proc/{pid}/wchan").read_text():
                    break
                time.sleep(0.025)
            else:
                raise RuntimeError("service did not reach epoll wait")
            result = client.tool("script_run", src=PROBE, result_wait_ms=10000)
            values = logs(result)
            if not values:
                raise AssertionError(result)
            data = json.loads(values[0][0])
            if not data["loopType"]:
                issues = [x["value"].get("code") for x in result["output"]]
                assert "DWARF_LOOKUP_LIMIT" in issues, result
                print(
                    "Cold typeOfVar reached its foreground budget; checking the warmed index",
                    flush=True,
                )
                retry = client.tool(
                    "script_run",
                    src="""
                    for (let i=0; i<8; ++i) {
                        await sleep(200);
                        if (await m.typeOfVar("service_loop")) { console.log(true); break; }
                    }
                """,
                    result_wait_ms=12000,
                )
                data["loopType"] = logs(retry) == [[True]]
                if not data["loopType"]:
                    print(retry, flush=True)
            print(json.dumps(data))
            assert "epoll_pwait" in data["frames"] and "uv_run" in data["frames"], data
            assert data["loopType"] and int(data["active"], 0) == 1, data
            for field, expected in (
                ("asyncLoop", "loop"),
                ("asyncCallback", "callback"),
                ("timerCallback", "timer"),
            ):
                assert int(data[field], 0) == int(data[expected], 0), data
        finally:
            try:
                if client:
                    client.close()
            finally:
                server.terminate()
                server.wait(timeout=10)
                if pidfd is not None:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    finally:
                        os.close(pidfd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("service", type=Path, help="DWARF build of service")
    args = parser.parse_args()
    verify(args.bin_dir.resolve(), args.service.resolve())
