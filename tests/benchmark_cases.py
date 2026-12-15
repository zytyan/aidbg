"""Serial MCP workloads. Keep assertions outside the individual RPC timers."""

import json
import os
import select
import subprocess
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

from server_fixture import wait_for_socket
from session import GDB_RUN_TO, STEP_CATCH_TIMING, STEP_FULL_TIMING, STEP_TIMING, Client, logs
from snapshot_timing import memory_kib, run_round

HIT = GDB_RUN_TO + """
const address = (await dbg.getSymbol("fixture_stop"))!.address;
const arm = await dbg.measure(() => fmt.gdb("tbreak *0x" + address.toString(16)));
const hit = await dbg.measure(async () => {
    await fmt.gdb("continue");
    await waitForNativeStop(() => dbg.resources.thread(dbg.pid).state?.startsWith("t") === true &&
        dbg.thread(dbg.pid).backtrace(1)[0]?.pc === address);
});
console.log("breakpoint", arm.elapsedMs, hit.elapsedMs);
"""
INSPECT = """
const Packet = m.fromDwarf("Packet");
const symbol = await dbg.getSymbol("packet");
if (!symbol) throw new Error("packet missing");
const value = Packet.at(symbol.address);
const batch = dbg.measure(() => {
    for (let i=0; i<100; i++) {
        if ((value.$toJS() as {length:number}).length !== 3) throw new Error("bad packet");
    }
});
console.log(batch.elapsedMs);
"""


class BenchClient(Client):
    def __init__(self, binary, socket):
        self.initialize(binary, str(socket))
        self.samples = defaultdict(list)
        self.requests = []

    def call(self, label, name, /, **args):
        start = time.monotonic_ns()
        result = self.rpc("tools/call", name=name, arguments={"output_format": "structured", **args})
        elapsed = time.monotonic_ns() - start
        assert not result.get("isError"), (label, result)
        reply = result["structuredContent"]
        assert not reply.get("target_error") and not reply.get("error"), (label, reply)
        self.samples[label].append(elapsed / 1e6)
        if name not in ("connect", "docs"):
            op = "input" if name == "send_input" else name
            script = reply["result"]["script_id"] if op in ("script_run", "script_wait") else None
            self.requests.append((label, op, script))
        if name in ("script_run", "gdb", "script_wait") and args.get("wait_ms") != 0:
            assert reply["result"]["status"] == "completed", (label, reply)
            assert not any(r["value"]["kind"] == "script_error" for r in reply["output"]), reply
        return reply

    def execute(self, label, src):
        return logs(self.call(label, "script_run", src=src, wait_ms=10000))

    def text(self, name):
        start = time.monotonic_ns()
        result = self.rpc("tools/call", name=name, arguments={})
        self.samples[name + ".text"].append((time.monotonic_ns() - start) / 1e6)
        assert not result.get("isError"), result
        if name == "status":
            self.requests.append(("status.text", "status", None))
        return result["content"][0]["text"]


def workload(c, socket, fixture, dump):
    connected = c.call(
        "connect", "connect", session="benchmark-session-00000001", socket=str(socket), new_session=True
    )
    assert connected["status"] == "connected"
    for _ in range(5):
        assert c.call("docs", "docs")
        assert "Quick Start" in c.text("docs")
    start = time.monotonic_ns()
    run = c.call("run", "run", path=str(fixture), pause=True)
    pid = run["result"]["pid"]
    assert run["paused_threads"] == [pid] and run["result"]["scratchpad"], run
    [[kind, arm, hit]] = c.execute("breakpoint", HIT)
    assert kind == "breakpoint", kind
    c.samples["flow.run_to_hit"].append((time.monotonic_ns() - start) / 1e6)
    c.samples["inner.arm"].append(arm)
    c.samples["inner.continue"].append(hit)
    for _ in range(5):
        assert c.call("status", "status")["paused_threads"] == [pid]
        assert "State: paused" in c.text("status")
        assert c.execute("script.simple", "console.log(6*7);") == [[42]]
    c.call("ps", "ps", limit=10)
    table = c.call("syscall_table", "syscall_table", name="mmap")["result"]
    assert len(table["syscalls"][0]["parameters"]) == 6
    assert c.call("elf_info", "elf_info", module="main")["result"]["instance"]["base"]

    for label, cmd in (
        ("registers", "info registers"),
        ("memory", "x/16xb packet"),
        ("stack.first", "bt"),
        ("stack.repeat", "bt"),
        ("symbol", "info symbol fixture_stop"),
        ("disassemble", "x/1024i fixture_disassembly"),
    ):
        reply = c.call("gdb." + label, "gdb", command=cmd)
        out = reply["output"]
        while reply["session"]["moreOutput"]:
            reply = c.call("gdb." + label + ".page", "syscall_table", name="read")
            assert reply["output"], reply
            out.extend(reply["output"])
        text = "\n".join(row["value"]["text"] for row in out if row["value"]["kind"] == "fmt")
        assert text and (not label.startswith("stack") or "fixture_stop" in text), (cmd, text)
        if label == "disassemble":
            assert len(text.splitlines()) >= 1024
    for kind in ("first", "repeat"):
        [[ms]] = c.execute("types." + kind, INSPECT)
        c.samples["inner.convert100." + kind].append(ms)
    assert c.execute(
        "memory.write_read",
        """
        const address = (await dbg.getSymbol("packet"))!.address;
        dbg.memory.writeUint32(address, 42);
        console.log(dbg.memory.readUint32(address));
        dbg.memory.writeUint32(address, 3);
    """,
    ) == [[42]]
    assert c.execute(
        "step",
        """
        await dbg.thread(dbg.pid).withPauseThis(async t => {
            const pc = t.backtrace(1)[0].pc;
            await t.step();
            console.log(t.backtrace(1)[0].pc !== pc);
        });
    """,
    ) == [[True]]

    start = time.monotonic_ns()
    question = c.call("ask", "script_run", src="console.log(await dbg.ask({},5000));", wait_ms=0)
    inputs = question["waiting_inputs"]
    while not inputs and time.monotonic_ns() - start < 3_000_000_000:
        inputs = c.call("poll", "ps", limit=1)["waiting_inputs"]
    answer = c.call("send_input", "send_input", handler=inputs[0]["handler"], data="ok")
    done = c.call("script_wait", "script_wait", script_id=question["result"]["script_id"], wait_ms=5000)
    assert logs(answer) + logs(done) == [["ok"]], (answer, done)
    c.samples["flow.ask_answer"].append((time.monotonic_ns() - start) / 1e6)
    c.samples.pop("poll", None)

    start = time.monotonic_ns()
    c.execute("core.save", f'dbg.coredump({json.dumps(str(dump))}, "full");')
    c.execute("kill", "await dbg.kill();")
    core = c.call("core.open", "core_open", path=str(dump), executable=str(fixture))
    assert core["result"]["dwarf_available"]
    frames = c.call("core.snapshot", "snapshot", sync_symbols=True)["result"]["threads"][0]["frames"]
    assert any(f.get("symbol") == "fixture_stop" for f in frames), frames
    c.samples["flow.save_to_inspect"].append((time.monotonic_ns() - start) / 1e6)

    c.call("run.steps", "run", path=str(fixture), pause=True, arg=["steps"])
    [[next_ms, source_ms]] = c.execute("step.scenario", STEP_TIMING)
    c.samples["inner.next1024"].append(next_ms)
    c.samples["inner.source16"].append(source_ms)
    assert c.execute("exit.steps", """
        await fmt.gdb("continue");
        console.log((await dbg.waitExit(3000)).kind);
    """) == [["exit"]]

    c.call("run.steps.catch", "run", path=str(fixture), pause=True, arg=["steps"])
    [[caught_ms]] = c.execute("step.catch", STEP_CATCH_TIMING)
    c.samples["inner.next1024.catch"].append(caught_ms)
    c.execute("kill.steps.catch", "await dbg.kill();")

    c.call("run.steps.full", "run", path=str(fixture), pause=True, arg=["steps"])
    [[full_ms]] = c.execute("step.full", STEP_FULL_TIMING)
    c.samples["inner.next1024.full"].append(full_ms)
    c.execute("kill.steps.full", "await dbg.kill();")

    with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE) as target:
        try:
            assert select.select([target.stdout], [], [], 5)[0] and target.stdout.readline() == b"ready\n"
            attached = c.call("attach", "attach", pid=target.pid, pause=True)
            assert attached["paused_threads"] == [target.pid]
            c.execute("detach", "await dbg.detach();")
        finally:
            target.kill()


def attribute(requests, log):
    prefix = "aidbg request timing "
    records = [json.loads(line[len(prefix) :]) for line in log.splitlines() if line.startswith(prefix)]
    observed = {r["operation"] for r in records}
    workers = iter(r for r in records if "worker_ns" in r)
    labels = {}
    for label, op, script in requests:
        # core_open loads on a background thread, then commits via Command::Result.
        for expected in [op, "result"] if op == "core_open" else [op]:
            # Older workers do not instrument these two early-return paths.
            if expected in ("status", "core_open") and expected not in observed:
                continue
            r = next(workers, {})
            assert (r.get("operation"), r.get("script_id")) == (expected, script), (label, r)
            assert sum(r["phases_ns"].values()) == r["worker_ns"]
            labels[r["request_id"]] = label if expected == op else label + ".reply"
    assert next(workers, None) is None
    for r in records:
        r["case"] = labels[r["request_id"]]
    assert {"input", "event"} <= {r["phase"] for r in records if "elapsed_ns" in r}
    return records


def live(binaries, fixture, profile):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile(mode="w+") as log:
        socket = Path(tmp) / "server.sock"
        env = {**os.environ, "AIDBG_REQUEST_TIMING": str(int(profile))}
        env.pop("AIDBG_SNAPSHOT_TIMING", None)
        with subprocess.Popen(
            [binaries / "aidbg-server", "--socket", socket, "--state-dir", tmp], env=env, stderr=log
        ) as server:
            try:
                wait_for_socket(server, socket)
                start = time.monotonic_ns()
                client = BenchClient(binaries / "aidbg", socket)
                client.samples["initialize"].append((time.monotonic_ns() - start) / 1e6)
                try:
                    workload(client, socket, fixture, Path(tmp) / "dump.zst")
                    memory = {"client": memory_kib(client.process.pid), "server": memory_kib(server.pid)}
                finally:
                    client.close()
            finally:
                server.terminate()
                server.wait(timeout=10)
        log.seek(0)
        return {
            "ms": client.samples,
            "memory_kib": memory,
            "workers": attribute(client.requests, log.read()) if profile else [],
        }


def collect(binaries, fixtures, index, profile):
    row = live(binaries, fixtures / "session", profile)
    row.update(profile=profile, index=index, snapshots=[])
    args = SimpleNamespace(
        client=binaries / "aidbg", server=binaries / "aidbg-server", fixture=fixtures / "D04"
    )
    for mode in ("deferred", "sync") if index % 2 else ("sync", "deferred"):
        row["snapshots"].extend(run_round(args, index, str(int(profile)), mode, emit=False))
    return row
