#!/usr/bin/env python3
"""Verify launch ordering and request attribution across asynchronous waits."""

import argparse
import json
import os
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from server_fixture import wait_for_socket
from session import Client, assert_rc

import signal

def entry_pc(pid):
    proc = Path(f"/proc/{pid}")
    auxv = dict(struct.iter_unpack("=QQ", (proc / "auxv").read_bytes()))
    base = auxv[7]  # AT_BASE, the ELF interpreter's load address
    if not base:
        return auxv[9]  # AT_ENTRY for a static executable
    for row in (proc / "maps").read_text().splitlines():
        fields = row.split(maxsplit=5)
        if int(fields[0].split("-")[0], 16) == base:
            with open(fields[5], "rb") as interpreter:
                interpreter.seek(24)  # ELF64 e_entry
                return base + struct.unpack("=Q", interpreter.read(8))[0]
    raise AssertionError("missing ELF interpreter mapping")


def check(bin_dir, fixture):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile(mode="w+") as log:
        socket=Path(tmp)/"timing.sock"
        server=subprocess.Popen([bin_dir/"aidbg-server","--socket",socket,"--state-dir",tmp],
                                env={**os.environ,"AIDBG_REQUEST_TIMING":"1"},stderr=log)
        client=fd=None
        try:
            wait_for_socket(server,socket)
            client=Client(bin_dir/"aidbg",str(socket),os.urandom(20).hex())
            launched=client.tool("run",path=str(fixture.resolve()))
            pid=launched["result"]["pid"]
            fd=os.pidfd_open(pid)
            assert launched["paused_threads"]==[pid] and not launched["signals"],launched
            assert launched["result"]["reason"]=="exec" and launched["result"]["scratchpad"],launched
            assert int(client.gdb("p/x $pc"),16)==entry_pc(pid)
            code="""#include <aidbg.h>
            int main(void) {
                if (aidbg_wait(2000)) {
                    if (aidbg_hit("fixture_stop")) return aidbg_tid();
                }
                return -1;
            }"""
            ready=client.c(code,until="armed")
            assert ready["status"]=="armed",ready
            sid=ready["script_id"]
            first=client.wait(sid,result_wait_ms=50)
            assert first["wait_timeout"] and not first["terminal"],first
            lookup="extern struct Packet packet; int main(void) { return packet.payload.octets[0]; }"
            pending=client.c(lookup,result_wait_ms=0)
            assert_rc(client.wait(pending["script_id"]),0x78)
            assert client.tool("status")["paused_threads"]==[pid]
            assert "C_TARGET_BUSY" in client.gdb("p/x $pc",error=True)
            client.gdb("continue")
            result=client.wait(sid,result_wait_ms=2500)
            assert_rc(result,pid)
            assert result["hits"]["delivered"]==1
            client.gdb("detach")
        finally:
            if fd is not None:
                try: signal.pidfd_send_signal(fd,signal.SIGKILL)
                except ProcessLookupError: pass
                os.close(fd)
            if client:client.close()
            server.terminate()
            server.wait(6)
        log.seek(0)
        prefix="aidbg request timing "
        rows=[json.loads(row[len(prefix):]) for row in log if row.startswith(prefix)]
        for row in rows:
            if "worker_ns" in row: assert sum(row["phases_ns"].values())==row["worker_ns"],row
        for script in (sid,pending["script_id"]):
            trace=[r for r in rows if r.get("script_id")==script]
            submitted,=[r for r in trace if r["operation"]=="c_run"]
            settled,=[r for r in trace if r["operation"]=="c_program"]
            assert submitted["request_id"]==settled["request_id"] and settled["outcome"]=="completed",trace
            assert all(r["request_id"]!=settled["request_id"] for r in trace if r["operation"]=="script_wait")
            if script==sid:
                assert settled["elapsed_ns"]>=50_000_000 and submitted["worker_ns"]<settled["elapsed_ns"],trace
        print("Original entry PC, background deadlines and C program timing linked to the submitting request")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries",type=Path)
    parser.add_argument("fixture",type=Path)
    args=parser.parse_args()
    check(args.binaries,args.fixture)
