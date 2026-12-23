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


def check_expression_cache(client):
    # The loop must keep reading the live slot and array at each
    # iteration, but bind packet just once. Rebinding a pointer at
    # the same AST node must also change the field offset/stride.
    cached = client.script("""
        await dbg.withPauseAll(async () => {
            await fmt.gdb("set $i=0; while $i<3; p packet.tail[$i]; set $i=$i+1; end");
            await fmt.gdb("set $i=0; set $p=&packet; set $a=&packet.tail[0]; " +
                "while $i<2; p $p->length; p $a[1]; set $p=&global_context; " +
                "set $a=&context_data[0]; set $i=$i+1; end");
        });
    """, result_wait_ms=5000)
    printed = [r["value"]["text"] for r in cached["output"] if r["value"]["kind"] == "fmt"]
    assert printed == ["4", "9", "15", "3", "9", "2", "2"], cached
    # The repeated JS expression receives new imports, then a
    # separate pause. There must be two bindings, not one or six.
    repeated = client.script("""
        const t = dbg.thread(dbg.pid);
        for (let n=0; n<2; n++) {
            await t.withPauseThis(async () => {
                for (let i=2; i>=0; i--)
                    console.log((await t.eval("packet.tail[$i]", {locals:{i}})).value);
            });
        }
    """, result_wait_ms=5000)
    assert logs(repeated) == [[15], [9], [4]] * 2, repeated
    refreshed = client.script("""
        const addr = (await dbg.requireSymbol("packet")).address;
        await dbg.thread(dbg.pid).withPauseThis(async t => {
            const length = async () => Number((await t.eval("packet.length")).value);
            const original = await length();
            try {
                dbg.memory.writeUint32(addr, 72);
                console.log(original, await length());
            } finally { dbg.memory.writeUint32(addr, original); }
            const key = dbg.arch === "x86_64" ? "rax" : "x0";
            const saved = Reflect.get(await t.readRegisters(), key);
            const read = async () => (await t.eval("$"+key+" == 42")).value;
            try {
                await t.writeRegisters({[key]:41n});
                const first = await read();
                await t.writeRegisters({[key]:42n});
                console.log(first, await read());
            } finally { await t.writeRegisters({[key]:saved}); }
            const pc = (await t.eval("$pc")).text;
            await t.stepi();
            console.log(pc !== (await t.eval("$pc")).text);
        });
    """, result_wait_ms=5000)
    assert logs(refreshed) == [[3, 72], [0, 1], [True]], refreshed
    return cached, repeated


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
                cached, repeated = check_expression_cache(client)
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
                client.tool("run", path=str(fixture.resolve()), arg=["attach-threads"], pause=False)
                try:
                    partial = client.script("""
                        const end = Date.now() + 2000;
                        while (dbg.threads().length < 2 && Date.now() < end) await sleep(5);
                        if (dbg.threads().length !== 2) throw Error("worker missing");
                        await dbg.thread(dbg.pid).withPauseThis(async t => {
                            for (let i=0; i<3; i++) console.log((await t.eval("packet.length")).value);
                        });
                        await dbg.withPauseAll(async threads => {
                            const [a,b] = threads;
                            const x = (await a.eval("$sp")).text;
                            const y = (await b.eval("$sp")).text;
                            console.log(x !== y, x === (await a.eval("$sp")).text);
                        });
                    """, result_wait_ms=5000)
                    assert logs(partial) == [[3], [3], [3], [True, True]], partial
                    assert not partial["paused_threads"], partial
                finally:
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
            def counts(reply):
                return next(r["counts"] for r in rows if r["operation"] == "script_run"
                            and r["script_id"] == reply["result"]["script_id"])
            assert counts(cached).get("expression_bind") == 4, counts(cached)
            assert counts(cached).get("expression_load_hit", 0) >= 2, counts(cached)
            assert counts(repeated).get("expression_bind") == 2, counts(repeated)
            assert counts(repeated).get("expression_load_hit", 0) >= 4, counts(repeated)
            # A running peer can unload or remap an image. Bypass cached addresses.
            assert counts(partial).get("expression_bind") == 3, counts(partial)
            print("Verified GDB and eval location reuse, changed imports, thread and pause invalidation")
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
