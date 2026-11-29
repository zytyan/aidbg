#!/usr/bin/env python3
"""Verify request attribution across debugger event and external input waits."""

import argparse
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from session import Client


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
                for _ in range(200):
                    if socket.exists():
                        break
                    time.sleep(0.025)
                client = Client(
                    str(bin_dir / "aidbg"), str(socket), os.urandom(20).hex()
                )
                client.tool(
                    "run", path=str(fixture.resolve()), pause=True, arg=["child"]
                )
                reply = client.tool(
                    "script_run",
                    src='await dbg.waitStops(1,60); await dbg.ask({kind:"test"},3000);',
                    wait_ms=0,
                )
                script_id = reply["result"]["script_id"]
                for _ in range(200):
                    inputs = client.tool("ps")["waiting_inputs"]
                    if inputs:
                        break
                    time.sleep(0.01)
                assert len(inputs) == 1, inputs
                client.tool("send_input", handler=inputs[0]["handler"], data="ok")
                client.tool("script_wait", script_id=script_id, wait_ms=1000)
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
