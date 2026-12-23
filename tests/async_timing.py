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
from session import Client, logs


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
    with tempfile.TemporaryDirectory() as tmp:
        socket = Path(tmp) / "timing.sock"
        with tempfile.TemporaryFile(mode="w+") as log:
            server = subprocess.Popen(
                [bin_dir / "aidbg-server", "--socket", socket, "--state-dir", tmp],
                env={**os.environ, "AIDBG_REQUEST_TIMING": "1"},
                stderr=log,
            )
            client = None
            try:
                wait_for_socket(server, socket)
                client = Client(
                    str(bin_dir / "aidbg"), str(socket), os.urandom(20).hex()
                )
                launched = client.tool(
                    "run", path=str(fixture.resolve()), arg=["child"]
                )
                pid = launched["result"]["pid"]
                assert launched["paused_threads"] == [pid] and not launched["signals"], launched
                assert launched["result"]["reason"] == "exec" and launched["result"]["scratchpad"], launched
                frame = client.script("console.log(String((await dbg.thread(dbg.pid).backtrace(1))[0].pc));")
                assert int(logs(frame)[0][0]) == entry_pc(pid), frame
                # Timers run on the session loop, outside the JS promise queue.
                # A cold file lookup must yield even for this small fixture.
                layout = client.script(f"""
                    let fired = false;
                    setTimeout(() => {{ fired = true; }}, 0);
                    const T = await dbg.loadDwarfTypes({json.dumps(str(fixture.resolve()))}).fromDwarf("Spec03Packet");
                    console.log(fired, T.offsetOf("ipv4"));
                """, result_wait_ms=5000)
                assert logs(layout) == [[True, 4]], layout
                print("Verified session timer progress during a DWARF file lookup")
                reply = client.tool(
                    "script_run",
                    src='await dbg.waitExit(60); await dbg.ask({kind:"test"},3000);',
                    result_wait_ms=0,
                )
                script_id = reply["result"]["script_id"]
                for _ in range(200):
                    inputs = client.tool("status")["waiting_inputs"]
                    if inputs:
                        break
                    time.sleep(0.01)
                assert len(inputs) == 1, inputs
                client.tool("reply_to_ask", handler=inputs[0]["handler"], data="ok")
                client.tool("script_wait", script_id=script_id, result_wait_ms=1000)
                client.script("await dbg.kill();")
            finally:
                try:
                    if client:
                        client.close()
                finally:
                    server.terminate()
                    server.wait(timeout=10)
            log.seek(0)
            marker = "aidbg request timing "
            rows = [
                json.loads(line[len(marker) :])
                for line in log
                if line.startswith(marker)
            ]
            launch = next(row for row in rows if row["operation"] == "run")
            assert {"launch_to_exec", "exec_exit", "scratchpad"} <= launch["phases_ns"].keys(), launch
            assert not launch["counts"].get("scratchpad_retry"), launch
            assert sum(launch["phases_ns"].values()) == launch["worker_ns"], launch
            print("Verified first-attempt scratchpad setup at the initial entry PC")
            run = next(
                row
                for row in rows
                if row["operation"] == "script_run" and row["script_id"] == script_id
            )
            waits = [
                row
                for row in rows
                if row["operation"] == "script_async_wait"
                and row["request_id"] == run["request_id"]
            ]
            assert [(w["phase"], w["outcome"]) for w in waits] == [
                ("event", "timeout"),
                ("input", "input"),
            ], waits
            assert (
                all(w["script_id"] == script_id for w in waits)
                and waits[0]["elapsed_ns"] >= 50_000_000
            ), waits
            print(
                "Verified event and input wall time use the submitting script's request ID"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    check(args.bin_dir.resolve(), args.fixture)
