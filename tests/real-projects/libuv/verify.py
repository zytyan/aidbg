#!/usr/bin/env python3
"""Verify cross-module DWARF from a late stop inside the libuv fixture's wait."""

import argparse
import re
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from server_fixture import wait_for_socket
from session import Client, assert_rc, output

PROBE = r"""#include <aidbg.h>
#include <stdio.h>
extern uv_loop_t service_loop;
extern uv_async_t notifications;
extern uv_timer_t startup;
int main(void) {
    aidbg_pause(one(MAIN_TID), 75) {
        printf("active=%u loop=%p async=%p timer=%p\n",service_loop.active_handles,
               (void *)notifications.loop, (void *)notifications.async_cb, (void *)startup.timer_cb);
        aidbg_bt(10);
    }
    return 0;
}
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
            # Obtain independent symbol addresses before taking the frame snapshot.
            oracle = [int(re.search(r"0x[0-9a-f]+",client.gdb(f"info address {name}")).group(),16)
                      for name in ("service_loop","consume","ready")]
            result = client.c(PROBE.replace("MAIN_TID",str(pid)),result_wait_ms=10000)
            assert_rc(result,0)
            trace = output(result)
            print(trace)
            assert "epoll" in trace and "uv_run" in trace, trace
            sample = re.search(r"active=1 loop=(0x\w+) async=(0x\w+) timer=(0x\w+)",trace)
            assert sample and [int(x,16) for x in sample.groups()] == oracle, (trace,oracle)
            assert not client.tool("status")["paused_threads"]
            client.gdb("detach")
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
