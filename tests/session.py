#!/usr/bin/env python3
"""Exercise the public MCP entry point using only locally launched fixtures."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from itertools import product
import json
import os
import re
from pathlib import Path
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import time

from server_fixture import wait_for_socket
from sparse_elf import elf_header, validate as validate_sparse_elf
from transport_mock import TransportMock, validate_transport_recovery

from web import http_req

TOOLS = {"connect", "run", "attach", "script_run", "script_wait", "core_open", "reply_to_ask", "reject_ask",
         "shell", "status", "gdb", "docs"}


class Client:
    def initialize(self, executable, socket, use_env=False, web=False):
        environment = {**os.environ, "AIDBG_SERVER": socket} if use_env else None
        args = [executable, "mcp"]
        if web:
            self.web_token = os.urandom(24).hex()
            args.extend(["--web", "127.0.0.1:0", "--web-token", self.web_token])
        self.process = subprocess.Popen(
            args, env=environment,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if web:
            notice = self.process.stderr.readline().decode()
            self.web_url = re.search(r"http://127\.0\.0\.1:\d+", notice).group()
        self.counter = 0
        info = self.rpc("initialize", protocolVersion="2024-11-05", capabilities={},
                        clientInfo={"name": "aidbg integration test", "version": "1"})
        self.instructions = info["instructions"]
        self.write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def __init__(self, executable, socket, token, *, resume=False, use_env=False, web=False):
        self.initialize(executable, socket, use_env, web)
        docs = self.rpc("tools/call", name="docs", arguments={"section": "all", "output_format": "structured"})["structuredContent"]
        debugger_types = self.rpc("resources/read", uri=docs["full_api"])["contents"][0]["text"]
        node_types = self.rpc("resources/read", uri="aidbg://node.d.ts")["contents"][0]["text"]
        assert debugger_types.replace("export declare ", "export ") in docs["declarations"]
        assert 'declare const $: AidbgGlobals & import("aidbg").GlobalScope;' in docs["declarations"]
        assert 'declare const AbortController: typeof import("aidbg").AbortController;' in docs["declarations"]
        assert 'declare const createCompletion: typeof import("aidbg").createCompletion;' in docs["declarations"]
        assert node_types == docs["modules"]
        text = self.rpc("tools/call", name="docs", arguments={})["content"][0]["text"]
        assert "Quick Start" in text and len(text.encode()) <= 8 * 1024 and "guide" in text, text
        self.basic_help = text
        assert self.instructions == text
        self.quick_start = self.rpc("tools/call", name="docs",
                                    arguments={"section": "guide"})["content"][0]["text"]
        full = self.rpc("tools/call", name="docs", arguments={"section": "all"})["content"][0]["text"]
        assert docs["declarations"].strip() in full and node_types.strip() in full
        for section, declaration in {
            "debugger": "interface Debugger", "types": "interface TypeSystem",
            "value": "namespace Value", "format": "interface Format",
            "events": "type WaitResult", "breakpoints": "interface BreakpointOptions",
        }.items():
            docs_section = self.rpc("tools/call", name="docs", arguments={"section": section})
            assert declaration in docs_section["content"][0]["text"], docs_section
            if section == "events":
                assert "function createCompletion()" in docs_section["content"][0]["text"], docs_section
        workflow = self.rpc("tools/call", name="docs", arguments={"section": "core_dump"})["content"][0]["text"]
        assert "export const someCustomVar" in workflow and "dbg.attachBtf" in workflow, workflow
        unknown = self.rpc("tools/call", name="docs", arguments={"section": "invalid"})
        assert unknown["isError"] and "Unknown docs section" in unknown["content"][0]["text"], unknown
        disconnected = self.rpc("tools/call", name="shell", arguments={"command": "true", "output_format": "structured"})
        assert disconnected["isError"] and "connect" in disconnected["structuredContent"]["error"], disconnected
        connect_args = {"session": token, "new_session": not resume, "output_format": "structured"}
        if not use_env:
            connect_args["socket"] = socket
        connected = self.rpc("tools/call", name="connect", arguments=connect_args)
        data = connected["structuredContent"]
        assert data["status"] == "connected" and data["socket"] == socket, connected
        assert data["session"] == token and data["resumed"] == resume, connected
        assert data["client_version"] == data["server_version"] and data["server_version"], connected
        failed = self.rpc("tools/call", name="connect", arguments={"socket": socket + ".missing"})
        assert failed["isError"], failed

    def write(self, message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def rpc(self, method, *, protocol_error=False, **params):
        self.counter += 1
        self.write(dict(jsonrpc="2.0", id=self.counter, method=method, params=params))
        readable, _, _ = select.select([self.process.stdout], [], [], 20)
        if not readable:
            raise AssertionError(f"timed out on {method}")
        line = self.process.stdout.readline()
        assert line, (method, self.process.poll())
        reply = json.loads(line)
        assert reply.get("id") == self.counter and ("error" in reply) == protocol_error, reply
        return reply["error" if protocol_error else "result"]

    def tool(self, name, /, *, error=False, **arguments):
        result = self.rpc("tools/call", name=name, arguments={**arguments, "output_format": "structured"})["structuredContent"]
        if error and result.get("error_code"):
            return result
        assert {"paused_threads", "waiting_inputs", "running_scripts", "output"} <= result.keys(), result
        if not error:
            assert result["error"] is None and result["target_error"] is None, result
        return result

    def script(self, source, *, invalid=False, result_wait_ms=None):
        options = {} if result_wait_ms is None else {"result_wait_ms": result_wait_ms}
        result = self.tool("script_run", src=source, **options)
        if invalid:
            assert result["result"]["status"] == "check_failed", result
        else:
            assert result["result"]["status"] != "check_failed", result
            assert not any(row["value"]["kind"] == "script_error" for row in result["output"]), result
        return result

    def web_snapshot(self, *, error=False, **options):
        endpoint = "snapshot_symbols" if "snapshot_id" in options else "snapshot"
        code, body = http_req(self.web_url, "POST", "/api/" + endpoint, options,
                              {"X-Aidbg-Token": self.web_token})
        data = json.loads(body)
        assert data["ok"] != error, (code, data)
        return data["reply"]

    def elf(self, *, error=False, **options):
        query = f"dbg.elfInfo({json.dumps(options)})"
        if error:
            result = self.script("try {" + query + "} catch(e) {console.log(String(e));}")
            return logs(result)[0][0]
        result = self.script("console.log(JSON.stringify(" + query + "));")
        return json.loads(logs(result)[0][0])

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            if self.process.wait(timeout=5) != 0:
                raise AssertionError(self.process.stderr.read().decode())


# These disposable fixtures start at an explicit exec stop. Each operation
# preserves that pre-existing stop, including the trip to a source location.
RUN_TO = """
async function runTo(at: string | bigint) {
    const address = typeof at === "string" ? (await dbg.requireSymbol(at)).address : at;
    await dbg.thread(dbg.pid).withPauseThis(t => t.runToAddress(address));
    if ((await dbg.thread(dbg.pid).backtrace(1))[0]?.pc !== address) throw Error("wrong destination");
}
"""

WAIT_FOR_STOP = """
async function waitForNativeStop(matched: () => boolean) {
    const end = Date.now() + 5000;
    while (Date.now() < end) {
        await sleep(5);
        if (matched()) return;
    }
    throw Error("native stop timeout");
}
"""


def logs(result):
    return [row["value"]["values"] for row in result["output"]
            if row["value"]["kind"] == "console"]


def await_state(client, predicate):
    end = time.monotonic() + 8
    output = []
    while time.monotonic() < end:
        reply = client.tool("shell", command=":")
        output.extend(reply["output"])
        if predicate(reply):
            reply["output"] = output
            return reply
        time.sleep(.03)
    raise AssertionError(("condition timed out", output))


def collect_pages(client, page):
    output = list(page["output"])
    while page["session"]["moreOutput"]:
        page = client.tool("shell", command=":")
        assert page["output"], page
        output.extend(page["output"])
        assert len(output) < 2048
    return output


def validate_shell(client):
    with tempfile.TemporaryDirectory() as cwd:
        ran = client.tool("shell", cwd=cwd, command="pwd; cat; printf problem >&2; exit 7")["result"]
        assert ran["stdout"] == cwd + "\n" and ran["stderr"] == "problem" and ran["exit_code"] == 7, ran
        assert not ran["timed_out"] and ran["signal"] is None and ran["elapsed_ms"] >= 0
        stalled = client.tool("shell", cwd=cwd, timeout_ms=100,
                              command="printf ready; (sleep .4; touch leaked) &")["result"]
        assert stalled["timed_out"] and stalled["exit_code"] is None and stalled["stdout"] == "ready", stalled
        time.sleep(.45)
        assert not Path(cwd, "leaked").exists()
    bulk = client.tool("shell", command="yes out | head -c 150000; yes err | head -c 150000 >&2")["result"]
    for stream in ("stdout", "stderr"):
        assert bulk[stream + "_truncated"] and len(bulk[stream]) == 65536
    assert bulk["exit_code"] == 0 and not bulk["timed_out"]
    for options in ({"command": " "}, {"command": "true", "timeout_ms": 0}, {"command": "true", "cwd": "/dev/null"}):
        assert client.tool("shell", error=True, **options)["error"]
    interrupted = client.tool("shell", command="kill -TERM $$")["result"]
    assert interrupted["signal"] == signal.SIGTERM and interrupted["exit_code"] is None, interrupted
    # A slow server command must not starve the session's QuickJS timers.
    pending = client.script('await sleep(50); console.log("timer during shell");', result_wait_ms=0)
    reply = client.tool("shell", command="sleep .25")
    assert ["timer during shell"] in logs(reply) and not reply["running_scripts"], (pending, reply)


def validate_tool_diagnostics(client, fixture, owned):
    def call(name, **kwargs):
        return client.rpc("tools/call", name=name,
                          arguments={**kwargs, "output_format": "structured"})

    bad = call("connect", socket="/not/used", endpoint="http://127.0.0.1:1")
    assert bad["isError"] and bad["structuredContent"]["argument_keys"] == [
        "endpoint", "output_format", "socket"], bad
    for bad_args in ({"socket": 42}, {"unexpected,key": 42}):
        result = call("connect", **bad_args)
        assert result["isError"] and next(iter(bad_args)) in result["structuredContent"]["argument_keys"], result
    stale = call("connect", session="unknown-session-token-0123456789")
    assert stale["isError"] and stale["structuredContent"]["error_code"] == "SESSION_LOST", stale
    resumed = call("connect")["structuredContent"]
    assert resumed["resumed"] is True, resumed
    explicit = call("connect", socket=resumed["socket"])["structuredContent"]
    assert explicit["resumed"] is True and explicit["session"] == resumed["session"], explicit
    status = client.tool("status")
    assert status["server_version"] == resumed["server_version"] == resumed["client_version"], status

    validate_shell(client)

    for command in ("", " \t", " ;\n ; "):
        result = call("gdb", command=command)
        assert result["isError"] and "nonempty command" in result["structuredContent"]["error"], result
    fmt = client.script("""try { await fmt.gdb(" ; "); } catch (error) { console.log(String(error)); }""")
    assert any("nonempty command" in line[0] for line in logs(fmt)), fmt

    missing_pid = 2_147_483_647
    failed = client.tool("attach", pid=missing_pid, error=True)
    assert failed["diagnostic"]["message"] in failed["error"], failed
    assert f"pid {missing_pid}" in failed["error"] and f"/proc/{missing_pid}/status" in failed["error"], failed

    name = "aidbg-fixture-long-process-name"
    with subprocess.Popen([name, "ps-long-name"], executable=fixture, stdout=subprocess.PIPE, text=True) as process:
        try:
            assert process.stdout.readline().strip() == "ready"
            text = client.rpc("tools/call", name="shell", arguments={"command": f"ps -p {process.pid} -o pid,args"})
            assert name in text["content"][0]["text"] and "Exit 0" in text["content"][0]["text"], text
        finally:
            process.terminate()

    launched = client.tool("run", path=fixture, arg=["attach"], pause=True)["result"]
    pid = launched["pid"]
    owned.add(pid)
    try:
        for cmd, expected in (("x/gx &fixture_wide", "0xffffffffffffffff"),
                              ("x/gd &fixture_wide", "-1")):
            reply = client.tool("gdb", command=cmd)
            values = [entry["value"] for entry in reply["output"] if entry["value"]["kind"] == "fmt"]
            assert any(row["text"].endswith(": " + expected) for row in values), reply
        unsigned = client.script('console.log(fmt.sprintf("%p %#x", -1n, -1n));')
        assert logs(unsigned) == [["0xffffffffffffffff 0xffffffffffffffff"]], unsigned
    finally:
        client.script("await dbg.kill();")
        owned.remove(pid)


def validate_live_elf(client, fixture, owned):
    launched = client.tool("run", path=fixture, arg=["attach"], pause=True)["result"]
    pid = launched["pid"]
    owned.add(pid)
    try:
        summary = client.elf(module="main")
        assert Path(summary["path"]).name == Path(fixture).name and summary["instance"]["base"], summary
        checked = client.script("""
            const reject = (fn: () => unknown) => {
                try { fn(); } catch { return; }
                throw Error("accepted an invalid register or ELF input");
            };
            await dbg.thread(dbg.pid).withPauseThis(async thread => {
                const key = dbg.arch === "x86_64" ? "rax" : "x0";
                const snapshot = await thread.readRegisters();
                const saved = Reflect.get(snapshot, key);
                const invalid = async (values:any) => {
                    try { await thread.writeRegisters(values); } catch { return; }
                    throw Error("accepted invalid registers");
                };
                try {
                    await thread.writeRegisters({[key]:42n});
                    const actual = Reflect.get(await thread.readRegisters(), key);
                    if (actual !== 42n || Reflect.get(snapshot,key) !== saved || !Object.isFrozen(snapshot))
                        throw Error("register snapshot changed");
                    for (const bad of ["42", "0x2a", 42, -1n, 1n<<64n]) await invalid({[key]:bad});
                    console.log(key, typeof actual, String(actual));
                } finally {
                    await thread.writeRegisters({[key]:saved});
                }
                if (Reflect.get(await thread.readRegisters(), key) !== saved) throw Error("register restore failed");
                const vec = dbg.arch === "x86_64" ? "xmm0" : "v0";
                const bytes = Reflect.get(await thread.readFullRegisters(), vec);
                if (!(bytes instanceof Uint8Array)) throw Error("missing vector");
                await thread.writeRegisters({[vec]:bytes});
                await invalid({[vec]:Array.from(bytes)});
            });
            const base = BigInt(dbg.elfInfo({module:"main"}).instance!.base);
            const page = dbg.elfInfo({module:"main", instance:base, view:"address", address:42n});
            const hex = dbg.elfInfo({module:"main", instance:`0x${base.toString(16)}`, view:"address", address:"0X2A"});
            if (BigInt(page.virtual_address) !== 42n || hex.virtual_address !== page.virtual_address)
                throw Error("ELF address mismatch");
            for (const bad of ["42", "0x", "0x+2a", "0xGG", "0x10000000000000000", 42, -1n, 1n<<64n])
                reject(() => Reflect.apply(dbg.elfInfo, dbg, [{module:"main", view:"address", address:bad}]));
            reject(() => Reflect.apply(dbg.elfInfo, dbg, [{module:"main", instance:base.toString()}]));
            console.log("restored and verified");
        """, result_wait_ms=5000)
        rows = logs(checked)
        assert len(rows) == 2 and rows[0][1:] == ["bigint", "42"] and rows[1] == ["restored and verified"], checked
        print(f"Verified live {rows[0][0]} = 42n, restored it and checked ELF inputs", flush=True)
        if shutil.which("readelf"):
            headers = subprocess.check_output(["readelf", "-W", "-l", "-S", "-n", fixture], text=True)
            assert summary["load_segments"] == len(re.findall(r"^\s*LOAD\s+0x", headers, re.MULTILINE)), headers
            assert summary["note_segments"] == len(re.findall(r"^\s*NOTE\s+0x", headers, re.MULTILINE)), headers
            if summary["build_id"] is not None:
                assert f"Build ID: {summary['build_id']}" in headers, headers
        sections = client.elf(module=fixture, view="sections", name=".text")
        text = sections["items"][0]
        assert text["runtime_address"] is not None, text
        address = client.elf(module=Path(fixture).name, instance=summary["instance"]["base"],
                              view="address", runtime=True, address=text["runtime_address"])
        assert address["virtual_address"] == text["virtual_address"], address
        assert any(item["file_offset"] == text["file_offset"] for item in address["items"]), address
    finally:
        client.script("await dbg.kill();")
        owned.remove(pid)


def validate_types_and_input(client):
    tools = {tool["name"]: tool for tool in client.rpc("tools/list")["tools"]}
    assert set(tools) == TOOLS
    for text in (client.instructions, client.quick_start, tools["gdb"]["description"]):
        assert "traceHit" not in text and "createCompletion()" in text and "dbg.softwareBreakpointOnce" in text and ".waitHit(" in text, text
        assert re.search(r"dbg\.hardwareBreakpoint\b", text), text
    assert "dbg.hardwareWatchpointOnce" in client.instructions and "`dbg.hardwareWatchpoint`" in client.instructions
    assert logs(client.script("""
        console.log(count(3));
        function count(n: number): number { return n ? 1 + count(n-1) : 0; }
        const format = (x: any): string => typeof x === "object" ? format(x.pc) : String(x);
        try { throw Error(format({pc: 42n})); } catch (e: any) { console.log(e.message); }
    """)) == [[3], ["42"]]
    schema = {name: tool["inputSchema"]["properties"] for name, tool in tools.items()}
    assert set(schema["attach"]) == {"pid", "scratchpad", "output_format"}
    assert set(schema["docs"]["section"]["enum"]) == {
        "debugger", "types", "value", "format", "events", "breakpoints", "elf", "guide", "core_dump", "all"}
    for arguments in ({"topic":"symbols"}, {"section":"script_run"}, {"section":["guide"]}):
        error = client.rpc("tools/call", name="docs", arguments=arguments)
        hint = error["content"][0]["text"]
        assert error["isError"] and "docs({})" in hint and 'docs({section: "debugger"})' in hint, error
    error = client.rpc("tools/call", name="script_run", arguments={"script":"console.log(1)"})
    assert error["isError"] and "script_run({src:" in error["content"][0]["text"], error
    assert logs(client.script("""
        console.log((12.345).toFixed(1), typeof globalThis, Number.isSafeInteger(42),
            Math.trunc(1.5), [1,2,3].reduce((a,b) => a+b,0), "hello".slice(1).toUpperCase());
    """)) == [["12.3", "object", True, 1, 6, "ELLO"]]
    assert "run" not in schema["script_run"]
    assert {tuple(row["required"]) for row in tools["script_run"]["inputSchema"]["oneOf"]} == {("src",), ("client",), ("server",)}
    assert schema["run"]["pause"]["default"] is True and schema["run"]["scratchpad"]["default"] is True
    for name in ("script_run", "script_wait"):
        assert "result_wait_ms" in schema[name] and "wait_ms" not in schema[name]
        assert schema[name]["result_wait_ms"]["maximum"] == 300000 and schema[name]["result_wait_ms"]["default"] == 90000
    assert set(schema["shell"]) == {"command", "cwd", "timeout_ms", "output_format"}
    for old, replacement in (
        ("dbg.thread(1).passToTarget(false);", "discardSignalAndStayPaused"),
        ("dbg.softwareBreakpoint('main').tid;", "listMatchingThreadIdsNow"),
        ("await dbg.thread(1).withPauseThis(t => t.nextCall());", "runToAndEnterCall"),
        ("await dbg.waitOutput(1);", "dbg.process.waitOutput"),
    ):
        reply = client.script(old, invalid=True)
        assert any(replacement in item["message"] for item in reply["result"]["diagnostics"]), reply
    assert set(tools["gdb"]["inputSchema"]["properties"]) == {"command", "output_format"}
    assert "return immediately" in tools["gdb"]["description"]
    api = client.rpc("resources/read", uri="aidbg://debugger.d.ts")
    assert "interface TypeSystem" in api["contents"][0]["text"]
    assert logs(client.script("export const triple = (n: number) => n * 3; console.log(triple(7));")) == [[21]]
    assert logs(client.script("console.log($.triple(14));")) == [[42]]
    published = client.tool("script_run", src="""
        await sleep(150);
        export const probe = () => 7n;
        console.log(dbg.stringify({value: probe()}));
    """)
    assert published["result"]["status"] == "completed", published
    assert logs(published) == [['{"value":"7"}']], published
    assert logs(client.script("console.log($.probe());")) == [["7"]]
    pending = client.tool("script_run", result_wait_ms=1, src="await sleep(100); console.log('finished');")
    assert pending["result"]["status"] == "wait_timeout", pending
    completed = client.tool("script_wait", script_id=pending["result"]["script_id"])
    assert completed["result"]["status"] == "completed" and logs(completed) == [["finished"]], completed
    assert logs(client.script("""
        const number = m.u64();
        m.setPrettyPrinter(number, value => "u64:" + value.$read());
        console.log(number.value(8n));
        m.setPrettyPrinter(number, null);
        console.log(number.value(8n));
    """)) == [["u64:8"], ["8"]]
    # A type error must prevent even earlier statements from running.
    rejected = client.script('console.log("unexpected"); dbg.unknown();', invalid=True)
    assert logs(rejected) == [], rejected
    client.script('console.log(1n + 1);', invalid=True)
    wide = client.script("""
        const max = 18446744073709551615n;
        console.log(m.u64().value(max).$read() === max,
                    m.i64().value(-9223372036854775808n).$read() === -9223372036854775808n);
        for (const attempt of [() => m.u64().value(-1n), () => m.u64().value(max + 1n),
                               () => m.i64().value(9223372036854775808n)]) {
            try { attempt(); } catch (err) { console.log(err instanceof RangeError); }
        }
    """)
    assert logs(wide) == [[True, True], [True], [True], [True]], wide
    timed = client.tool("script_run",result_wait_ms=5000,src="""
        const a = dbg.measure(() => 7);
        const b = await dbg.measure(async () => { await sleep(5); return 9; });
        console.log(a.value, b.value, a.elapsedMs >= 0, b.elapsedMs >= 1);
    """)
    assert logs(timed) == [[7,9,True,True]], timed
    # Each continuation is well inside the two-second uninterrupted-JS limit.
    # The whole chain exceeds it without using timers or debugger RPCs to yield.
    slices = client.tool("script_run", result_wait_ms=8000, src="""
        for (let i=0; i<8; ++i) {
            await Promise.resolve();
            const end = Date.now() + 300;
            while (Date.now() < end) {}
        }
        console.log("finished chain");
    """)
    assert slices["result"]["status"] == "completed" and logs(slices) == [["finished chain"]], slices
    pair = client.script("""
        m.cdef(`struct Chain {int value; struct Chain *next;};
            typedef struct { int first; uint64_t items[2]; } Pair;`);
        const chain = m.Chain;
        function recursiveField(): number { return chain.at(0n).next.$deref().value.$read(); }
        const concrete = m.Pair;
        function fieldTypes() {
            const n: number = concrete.at(0n).first.$read();
            const b: bigint = concrete.at(0n).items[1].$read();
            return [n,b];
        }
        console.log(concrete.$size, concrete.offsetOf("items"), concrete.layout().includes("items"));
    """)
    assert logs(pair) == [[24,8,True]], pair
    client.script('m.template(T => m.class({field:T})).at(0n);', invalid=True)
    client.script('$.triple("wrong")', invalid=True)
    client.script("function f() { let $ = 1; return $; }", invalid=True)
    client.script("m.cdef('struct Broken { int x; int x; };');", invalid=True)
    client.script("m.cdef('#pragma pack(pop)');", invalid=True)
    client.script("m.cdef('struct BadAlign { _Alignas(3) int v; };');", invalid=True)
    client.script("m.Chain.at(0n).next = 3;", invalid=True)
    result = client.script("""
        m.cdef(`
            struct Tree {struct Tree *left; int value;};
            struct Nested {uint16_t size; struct {uint8_t *pointer;} item;};
        `);
        const Tree = m.Tree;
        const Node = m.Chain;
        const nested = m.Nested;
        function verify() { return Tree.at(0n).left.$deref().value.$read() + Node.at(0n).next.$deref().value.$read(); }
        console.log(Tree.$size, Node.$size, nested.$size);
    """)
    assert logs(result) == [[16, 16, 16]], result
    assert logs(client.script("export default function main() { console.log('unexpected'); } console.log('top');")) == [["top"]]
    reply = client.script("""
        const abort = new AbortController();
        setTimeout(() => abort.abort("cancelled"), 1);
        queueMicrotask(() => console.log("microtask"));
        try { await sleep(1000, abort.signal); } catch (reason) { console.log(reason); }
    """)
    timing = logs(reply)
    if reply["running_scripts"]:
        timing += logs(await_state(client, lambda row: not row["running_scripts"]))
    assert timing == [["microtask"],["cancelled"]], reply
    reply = client.script("""
        const done = createCompletion(), other = createCompletion();
        console.log(await done.wait(0), await done.wait(5));
        const first = done.wait(1000);
        const second = done.wait(1000);
        done.complete();
        done.complete();
        console.log(await first, await second, await done.wait(0), await other.wait(0));
        // A late completion cannot turn an expired timeout into success,
        // even if both are delivered in the same turn of the event loop.
        const early = createCompletion();
        const onTime = early.wait(20);
        early.complete();
        const late = other.wait(2);
        const end = dbg.monotonicMs() + 25;
        while (dbg.monotonicMs() < end) {}
        other.complete();
        console.log(await onTime, await late, await other.wait(0));
        for (const ms of [-1, 0.5, Infinity, 86400001]) {
            try { await done.wait(ms); } catch (e) { if (e instanceof RangeError) continue; }
            throw Error("invalid completion timeout accepted");
        }
    """, result_wait_ms=3000)
    assert logs(reply) == [[False, False], [True, True, True, False], [True, False, True]], reply
    client.script("await createCompletion().wait();", invalid=True)
    thrown = client.tool("script_run", src="const label: string = 'mapped';\nthrow new Error(label);")
    error = next(row["value"] for row in thrown["output"] if row["value"]["kind"] == "script_error")
    assert error["message"] == "mapped" and error["line"] == 2 and error["file"].endswith(".ts"), error
    assert ".ts:2" in error["stack"], error
    reply = client.script("console.log(await dbg.ask({}));")
    assert reply["result"]["status"] == "waiting_input", reply
    again = client.tool("script_wait", script_id=reply["result"]["script_id"], result_wait_ms=0)
    assert again["result"]["status"] == "waiting_input", again
    assert len(reply["running_scripts"]) == 1 and len(reply["waiting_inputs"]) == 1, reply
    handler = reply["waiting_inputs"][0]["handler"]
    status = client.tool("status")
    assert "Active scripts:" in status["result"], status
    assert status["waiting_inputs"] == reply["waiting_inputs"]
    assert status["running_scripts"] == reply["running_scripts"]
    reply = client.tool("reply_to_ask", handler=handler, data="first response")
    assert not reply["waiting_inputs"] and logs(reply) == [["first response"]], reply
    reply = client.script("try { await dbg.ask({}); } catch (error) { console.log((error as Error).message); }")
    handler = reply["waiting_inputs"][0]["handler"]
    reply = client.tool("reject_ask", handler=handler, msg="interrupt message")
    assert logs(reply) == [["interrupt message"]], reply
    reply = client.script("try { await dbg.ask({}, 10); } catch (error) { console.log((error as Error).message); }")
    if reply["waiting_inputs"]:
        reply = await_state(client, lambda state: not state["waiting_inputs"])
    assert logs(reply) == [["input timed out"]], reply


def validate_text_output(client, fixture, owned):
    def tool(name, /, *, error=False, **arguments):
        result = client.rpc("tools/call", name=name, arguments=arguments)
        if "structuredContent" in result:
            assert error and name == "script_run", result
            assert result["structuredContent"]["status"] == "check_failed", result
        assert bool(result.get("isError")) == error, result
        assert len(result["content"]) == 1 and result["content"][0]["type"] == "text", result
        return result["content"][0]["text"]

    def script(src, **args):
        return tool("script_run", src=src, **args)

    def running_id(text):
        match = re.search(r"Script #(\d+) running", text)
        assert match, text
        assert f"script_wait({{script_id: {match[1]}, result_wait_ms: 1000}})" in text, text
        return int(match[1])

    assert script("await Promise.resolve();") == "OK"
    assert script('await sleep(150); console.log("finished");') == "finished"
    source = 'const text: string = 123; console.log(text);'
    invalid = client.rpc("tools/call", name="script_run", arguments={"src": source})
    assert invalid["isError"], invalid
    diagnostic = invalid["structuredContent"]["diagnostics"][0]
    assert diagnostic["code"] == "2322" and diagnostic["source_line"] == source, invalid
    assert diagnostic["range"]["column"] == 7 and diagnostic["range"]["end_column"] > 7, invalid
    text = invalid["content"][0]["text"]
    assert "This script did not run" in text and "retry script_run" in text, invalid
    assert "Threads are paused" not in text, invalid
    assert "script.ts:1:7: error TS2322:" in text and "[end 1:" in text and "^" not in text, invalid
    runtime = script('throw new Error("runtime evidence");', error=True)
    assert "runtime evidence" in runtime and ".ts:1:" in runtime, runtime
    notice = "JSON.stringify formatted bigint values as decimal strings."
    encoded = script("""
        const wide = 18446744073709551615n;
        const text = JSON.stringify({pc: 0x1000n, values: [0n, -42n, wide, 1, null]});
        console.log(text);
        if (BigInt(JSON.parse(text).values[2]) !== wide) throw Error("lost precision");
        await Promise.resolve();
        console.log(JSON.stringify(-123456789012345678901234567890n));
        console.log(JSON.stringify({toJSON: () => 42n}));
        console.log(JSON.stringify(0, () => 7n));
        console.log(JSON.stringify((Object as any)(9n)));
    """)
    assert encoded.count(notice) == 1, encoded
    assert '{"pc":"4096","values":["0","-42","18446744073709551615",1,null]}' in encoded, encoded
    assert encoded.splitlines()[1:5] == ['"-123456789012345678901234567890"', '"42"', '"7"', '"9"'], encoded
    custom = script("""
        console.log(JSON.stringify({pc: 255n}, (_key: string, v: any) =>
            typeof v === "bigint" ? "0x" + v.toString(16) : v));
        const proto: any = Object.getPrototypeOf(1n);
        try {
            (Object as any).defineProperty(proto, "toJSON", {configurable:true, value:() => "custom"});
            console.log(JSON.stringify(1n, (_key: string, v: any) => typeof v + ":" + v));
        } finally { (Reflect as any).deleteProperty(proto, "toJSON"); }
        console.log(dbg.stringify({pc: 255n}));
    """)
    assert custom.splitlines() == ['{"pc":"0xff"}', '"string:custom"', '{"pc":"255"}'], custom
    circular = script("const x: any = {n:1n}; x.self = x; JSON.stringify(x);", error=True)
    assert "circular reference" in circular and notice not in circular, circular
    assert "withPauseThis" in script("await dbg.thread(1).stepi();", error=True)
    assert "select a target" in script("await dbg.kill();", error=True)
    values = script("""
        const row = { wide: 18446744073709551615n, empty: [], no: false,
            zero: 0, none: null, absent: undefined, circular: {} };
        row.circular = row;
        fmt.print("format");
        console.log(row);
        console.log(JSON.stringify({no:false, none:null, zero:0}));
    """)
    for evidence in ("18446744073709551615n", "empty: []", "no: false", "zero: 0",
                     "none: null", "absent: undefined", "<circular>",
                     '{"no":false,"none":null,"zero":0}'):
        assert evidence in values, (evidence, values)
    native = script('const custom = m.i32().withFormatter(v => "native=" + v.$read()); console.log(custom.value(42));')
    assert native == "native=42", native
    assert values.startswith("format\n") and "Script #" not in values, values
    limited = script('console.log({a: Array(100).fill(1), s: "é".repeat(1500)});')
    assert "68 more elements" in limited and "truncated string" in limited, limited
    deep = script('let row: unknown = 0; for (let i=0; i<10; i++) row = {child:row}; console.log(row);')
    assert "truncated at depth limit" in deep, deep
    huge = script('console.log("é".repeat(1100000));', result_wait_ms=3000)
    assert "Output truncated for display" in huge and "dropped" not in huge, huge[-200:]
    assert len(huge.encode()) <= 32768

    batch = script('console.log("first chunk " + "x".repeat(40000)); console.log("second chunk " + "y".repeat(40000));')
    assert "first chunk" in batch and "More script output is buffered" in batch, batch[:200]
    assert "second chunk" not in batch and "dropped" not in batch, batch[-200:]
    next_call = re.search(r"script_wait\(\{script_id: (\d+), result_wait_ms: 0\}\)", batch)
    assert next_call, batch[-300:]
    remainder = tool("script_wait", script_id=int(next_call[1]), result_wait_ms=0)
    assert "second chunk" in remainder and "dropped" not in remainder, remainder[-200:]

    # The second type check can take longer than a fixed sleep on debug ARM.
    script('"I know this is a no-op script"; export const outputGate = { open: false };')
    first = running_id(script('console.log("first"); while (!$.outputGate.open) await sleep(5); console.log("last");', result_wait_ms=0))
    second = running_id(script('await sleep(60); fmt.print("second"); $.outputGate.open = true;', result_wait_ms=0))
    done = tool("script_wait", script_id=first, result_wait_ms=2000)
    assert f"Script #{first} completed" in done and f"Script #{second} completed" in done, done
    assert done.index("second") < done.index("last"), done
    assert f"[Script #{first}]" in done and f"[Script #{second}]" in done, done

    failure_id = running_id(script('await sleep(60); throw new Error("async evidence");', result_wait_ms=0))
    failed = tool("script_wait", script_id=failure_id, error=True)
    assert f"Script #{failure_id} failed" in failed and "async evidence" in failed, failed
    asking = script('console.log(await dbg.ask({question: "Which thread?"}));')
    assert "Which thread?" in asking and "awaiting input" in asking, asking
    handler = asking.split("Request ", 1)[1].split(":", 1)[0]
    for action in ("reply_to_ask", "reject_ask"):
        assert f'{action}({{handler: "{handler}",' in asking, asking
    assert handler in tool("status")
    answered = tool("reply_to_ask", handler=handler, data="thread answer")
    assert "thread answer" in answered and "completed" in answered, answered

    pending = running_id(script("await sleep(10000);", result_wait_ms=0))
    waiting = running_id(script("await createCompletion().wait(10000);", result_wait_ms=0))
    started = tool("run", path=fixture, arg=["output"], pause=False)
    assert "Started process" in started and f"Script #{pending} cancelled" in started, started
    assert f"Script #{waiting} cancelled" in started, started
    deadline = time.monotonic() + 3
    recorded = started
    while "stdout tail" not in recorded or "stderr tail" not in recorded:
        assert time.monotonic() < deadline, recorded
        recorded += tool("shell", command=":")
    assert " stdout\nstdout tail" in recorded and " stderr\nstderr tail" in recorded, recorded
    assert "exited with code 39" in tool("status")

    with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE, text=True) as target:
        try:
            assert target.stdout.readline().strip() == "ready"
            attached = tool("attach", pid=target.pid)
            assert attached.startswith(f"Attached to PID {target.pid}.\nState: running"), attached
            for pause in (True, False):
                rejected = tool("attach", pid=target.pid, pause=pause, error=True)
                assert "withPauseThis" in rejected and "attach({pid})" in rejected, rejected
            resumed = tool("attach", pid=target.pid)
            assert "State: running" in resumed, resumed
            assert script("await dbg.detach();") == f"Detached from PID {target.pid}."
            assert target.poll() is None
        finally:
            if target.poll() is None:
                target.kill()

    running = tool("run", path=fixture, arg=["fault"], pause=True)
    pid = int(running.split("Started process ", 1)[1].split(":", 1)[0])
    owned.add(pid)
    stopped = script("""
        fmt.print("火".repeat(40000));
        console.log("é".repeat(40000));
        await fmt.gdb("continue");
        await sleep(100);
    """, result_wait_ms=3000)
    assert len(stopped.encode()) <= 32768 and "Output truncated for display" in stopped, stopped[-200:]
    assert "SIGSEGV" in stopped and "Fault address:" in stopped, stopped[-500:]
    remainder = tool("shell", command=":")
    assert "é" in remainder and "dropped" not in remainder, remainder[-200:]
    for text in (stopped, remainder, tool("status")):
        assert "Fatal SIGSEGV" in text and f"dbg.thread({pid}).deliverSignalAndResume" in text, text[-500:]
    killed = script("await dbg.kill();")
    assert killed == f"Killed process {pid}.", killed
    owned.remove(pid)

    running = tool("run", path=fixture, arg=["events"], pause=True)
    pid = int(running.split("Started process ", 1)[1].split(":", 1)[0])
    owned.add(pid)
    waiting = script("""
        const bp = dbg.softwareBreakpointOnce("fixture_stop", () => console.log("hits", 1));
        await fmt.gdb("continue");
        if (!await bp.waitHit(2000)) throw Error("timeout");
    """, result_wait_ms=3000)
    assert "hits 1" in waiting and "paused" not in waiting.lower(), waiting
    killed = script("await dbg.kill();")
    assert f"Killed process {pid}." in killed, killed
    owned.remove(pid)


def validate_quick_start(client, fixture, owned):
    launched = client.tool("run", pause=True, path=fixture, arg=["child"])
    pid = launched["result"]["pid"]
    owned.add(pid)
    for snippet in re.findall(r"```ts\n(.*?)```", client.quick_start, re.S):
        snippet = snippet.replace("/srv/build/libapp.so", str(fixture)).replace("libapp.so!packet",Path(fixture).name+"!packet")
        reply = client.tool("script_run", src=snippet, result_wait_ms=6000)
        assert reply["result"]["status"] == "completed", (snippet, reply)

    for command in ("bt", "thread apply all bt", "info registers", "info locals", "info args",
                    "info symbol main", "x/16xb main", "disassemble main", "x/80i main",
                    "disas /r main,+16", "i sharedlibrary", "frame 0; info line; bt 1", "x/2gx $sp"):
        reply = client.tool("gdb", command=command)
        assert reply["result"]["status"] == "completed", (command, reply)
    examples = {name: src for src, name in re.findall(
        r"`(await dbg\.(detach|kill)\([^`]*?\))`", client.quick_start)}
    detach, kill = examples["detach"], examples["kill"]
    client.script(kill + '; console.log("released");')
    owned.remove(pid)

    pid = client.tool("run", pause=True, path=fixture, arg=["child"])["result"]["pid"]
    owned.add(pid)
    sample = client.tool("gdb", command="break fixture_stop", error=True)["error"].split("\n", 1)[1]
    sample = sample.replace("target_fn", "fixture_stop").replace("if (!await bp.waitHit", 'await fmt.gdb("continue"); if (!await bp.waitHit', 1)
    reply = client.script(sample, result_wait_ms=6000)
    assert logs(reply) == [[pid]] and not reply["paused_threads"], reply
    reply = client.tool("script_run", src=detach + ";", result_wait_ms=6000)
    assert reply["result"]["status"] == "completed", reply
    owned.remove(pid)

    pid = client.tool("run", path=fixture, arg=["attach-threads"], pause=False)["result"]["pid"]
    owned.add(pid)
    for snippet in re.findall(r"```ts\n(.*?)```", client.basic_help, re.S):
        snippet = snippet.replace("/srv/build/libapp.so", str(fixture)).replace("libapp.so!packet",Path(fixture).name+"!packet")
        reply = client.tool("script_run", src=snippet, result_wait_ms=6000)
        assert reply["result"]["status"] == "completed" and not reply["paused_threads"], (snippet, reply)
    client.script("await dbg.kill();")
    owned.remove(pid)


def wait_probe_installed(client, reply):
    # A script can still be in the type checker when result_wait_ms elapses.
    # Synchronize with installation before sending the first service request.
    script_id = reply["result"]["script_id"]
    deadline = time.monotonic() + 3
    while True:
        assert reply["running_scripts"] and time.monotonic() < deadline, reply
        if any(row["script_id"] == script_id and row["value"].get("action") in ("once", "probe")
               for row in reply["output"]):
            return
        reply = client.tool("script_wait", script_id=script_id, result_wait_ms=10)


def validate_help_live(client, pid, request):
    # Execute each block unchanged. Drive the service only after the script
    # has installed its probe, and verify forward progress after every block.
    tools = client.rpc("tools/list")["tools"]
    description = next(t["description"] for t in tools if t["name"] == "script_run")
    src, _ = json.JSONDecoder().raw_decode(description.split("script_run({src: ", 1)[1])
    assert logs(client.script(src)) == [[3]]
    # The service is blocked in read(). Locate its caller by symbol, then check
    # that both successful and failed frame reads leave it able to reply.
    captured = client.script("""
        const t = dbg.thread(dbg.pid);
        const frame = (await t.backtrace(8)).findIndex(f => f.symbol === "progress_fixture");
        if (frame < 0) throw Error("missing service frame");
        const local = await t.localVar("local", {frame});
        const saved = await t.withPauseThis(paused => paused.localVar("local", {frame}));
        console.log(local.length.$read(), saved.length.$read(), ["R","S","D"].includes(t.status));
        try { await t.localVar("packet", {frame}); }
        catch (e) { console.log(String(e).includes("globalVar")); }
    """)
    assert logs(captured) == [[17, 17, True], [True]] and not captured["paused_threads"], captured
    request(b"V")
    snippets = re.findall(r"```ts\n(.*?)```", client.instructions, re.S)
    assert len(snippets) == 7 and "m.globalVar(" in snippets[0]
    assert "m.cdef(" in snippets[1] and 'm.globalVar("sample_buffer")' in snippets[2] and "m.cdef(" not in snippets[2]
    for snippet in snippets:
        count = 1 if ".waitHit(" in snippet else 3 if "createCompletion()" in snippet else 0
        reply = client.script(snippet, result_wait_ms=0 if count else 5000)
        if count:
            wait_probe_installed(client, reply)
            for i in range(count):
                request(bytes([65+i]))
            reply = client.tool("script_wait", script_id=reply["result"]["script_id"], result_wait_ms=3000)
        assert reply["result"]["status"] == "completed" and not reply["paused_threads"], (snippet, reply)
        assert not any(row["value"]["kind"].endswith("_error") for row in reply["output"]), reply
        values = logs(reply)
        if snippet == snippets[0]:
            assert values[:3] == [[3, 9], [12], [29]] and json.loads(values[3][0])["length"] == 3, reply
        elif "fmt.gdb(" in snippet:
            rendered = [r["value"]["text"] for r in reply["output"] if r["value"]["kind"] == "fmt"]
            assert not values and len(rendered) == 4, reply
            layout, length, memory, instructions = rendered
            assert "length" in layout and length == "3" and len(memory.splitlines()) == 16, reply
            assert memory.splitlines()[0].endswith(": 0x3") and "ret" in instructions, reply
        elif "m.cdef(" in snippet:
            assert values == [[32, 24, 65], [123]], reply
            assert not any(r["value"].get("code") == "CDEF_MISMATCH" for r in reply["output"]), reply
        elif snippet == snippets[2]:
            assert values == [[2, 1]], reply
        elif count == 1:
            address = logs(client.script('console.log(String((await dbg.requireSymbol("packet")).address));'))[0][0]
            assert values == [[address, 17]], reply
            assert not any(row["value"].get("action") == "evalRunning" for row in reply["output"]), reply
        elif count == 3:
            assert values == [[pid]], reply
        else:
            assert values[0] == [[pid]] and values[1][0], reply
        request(b"c")
    assert " enabled " not in str(client.tool("gdb", command="info breakpoints")["output"])


def validate_once(client, fixture, owned):
    pid = client.tool("run", path=fixture, arg=["child"])["result"]["pid"]
    owned.add(pid)
    blocked = client.script("""
        const bp = dbg.hardwareBreakpointOnce("fixture_stop", async ({thread}) => {
            await Promise.race([thread.finish(), sleep(3000).then(() => { throw Error("timeout"); })]);
        });
        await bp.waitHit(10000);
    """, invalid=True)
    assert "SCRIPT_WAIT_IN_CALLBACK" in str(blocked) and "waitHit" in str(blocked), blocked
    assert " enabled " not in str(client.tool("gdb", command="info breakpoints")["output"])
    reply = client.script("""
        const bp = dbg.softwareBreakpointOnce("fixture_stop", () => { throw Error("stale"); });
        const early = bp.waitHit(20), late = bp.waitHit(30000);
        console.log(await early, await late, await bp.waitHit(0), bp.listLocationsNow().length);
        const cancelled = dbg.pendingBreakpointOnce("unloaded_symbol", () => {});
        const waiting = cancelled.waitHit(30000);
        cancelled.remove();
        console.log(await waiting, await cancelled.waitHit(0));
        const cleared = dbg.softwareBreakpointOnce("fixture_stop", () => {});
        const external = cleared.waitHit(30000);
        await fmt.gdb("clear fixture_stop");
        console.log(await external);
        const bad = dbg.hardwareBreakpointOnce("fixture_stop", () => {});
        try { await bad.waitHit(-1); } catch (e) { console.log(String(e).includes("timeoutMs")); }
        if (bad.listLocationsNow().length) throw Error("invalid timeout leaked probe");
        for (let i = 0; i < 8; ++i) {
            const unused = dbg.hardwareBreakpointOnce("fixture_stop", () => {});
            if (await unused.waitHit(0) || unused.listLocationsNow().length) throw Error("leaked slot");
        }
        const missing = dbg.softwareBreakpointOnce("fixture_sum", () => {});
        let finished = false;
        const hit = dbg.hardwareBreakpointOnce("fixture_stop", async h => {
            await h.thread.finish();
            finished = true;
        });
        const a = hit.waitHit(3000), b = hit.waitHit(3000);
        await fmt.gdb("continue");
        console.log(await a, finished, await b, await hit.waitHit(0));
        console.log(await missing.waitHit(30000), (await dbg.waitExit(2000)).kind);
    """, result_wait_ms=5500)
    assert logs(reply) == [[False, False, False, 0], [False, False], [False], [True],
                           [True, True, True, True], [False, "exit"]], reply
    assert not reply["paused_threads"] and not reply["running_scripts"], reply
    assert not any(row["value"]["kind"] == "callback_error" for row in reply["output"]), reply
    owned.remove(pid)

    # Removing the last pending point also freezes peers to disarm the loader.
    # Exercise both orders of the interrupt and the concurrent INT3 delivery.
    for method in ("softwareBreakpointOnce", "hardwareBreakpointOnce") + ("pendingBreakpointOnce",) * 16:
        pid = client.tool("run", path=fixture, arg=["once-race"])["result"]["pid"]
        owned.add(pid)
        reply = client.script("""
            let hits = 0;
            const point = dbg.%s("remove_site", hit => {
                ++hits;
                console.log(hit.breakpoint.listLocationsNow().length,
                            hit.breakpoint.listMatchingThreadIdsNow().length);
                hit.breakpoint.remove();
                throw Error("intentional one-shot failure");
            });
            const unused = dbg.softwareBreakpointOnce("fixture_stop", () => { throw Error("unexpected hit"); });
            unused.remove(); unused.remove();
            await fmt.gdb("continue");
            try {
                await point.waitHit(4000);
                throw Error("waitHit swallowed the callback error");
            } catch (error) {
                if (String(error) !== "Error: intentional one-shot failure") throw error;
            }
            const exit=await dbg.waitExit(5000);
            console.log(hits, exit.kind==="exit" && exit.reason==="code" && exit.code);
        """ % method, result_wait_ms=6500)
        errors = [r for r in reply["output"] if r["value"]["kind"] == "callback_error"]
        assert len(errors)==1 and "intentional one-shot failure" in str(errors),reply
        assert logs(reply)==[[0,0],[1,0]] and not reply["paused_threads"],reply
        owned.remove(pid)


def validate_c_declarations(client, fixture, directory, owned):
    stripped = directory / "cdef-no-debug"
    subprocess.run(["objcopy", "--strip-debug", fixture, stripped], check=True)

    def output(reply):
        return [r["value"]["text"] for r in reply["output"] if r["value"]["kind"] == "fmt"]

    declaration = 'm.cdef("struct Packet { int count; }; extern struct Packet packet; int fixture_sum(int,int);");'
    for path in (fixture, str(stripped)):
        pid = client.tool("run", pause=True, path=path, arg=["child"])["result"]["pid"]
        owned.add(pid)
        try:
            client.script(RUN_TO + 'await runTo("fixture_stop");')
            if path == fixture:
                assert logs(client.script("""
                    const sum = await dbg.thread(dbg.pid).function("fixture_sum");
                    console.log((await sum(4, 5)).$read());
                """)) == [[9]]
                client.script(declaration + "dbg.unknown();", invalid=True)
                assert logs(client.script('console.log((await m.globalVar("packet")).length.$read());')) == [[3]]
                # A type alone must override a DWARF variable's referenced layout.
                override = client.script('m.cdef("struct Header { int first; };");')
                assert "CDEF_MISMATCH" in str(override["output"]), override
                assert logs(client.script('console.log((await m.globalVar("global_context")).first.$read());')) == [[42]]
                assert output(client.tool("gdb", command="p global_context.first")) == ["42"]
                submitted = client.script(declaration)
                warnings = [r["value"]["text"] for r in submitted["output"] if r["value"].get("code") == "CDEF_MISMATCH"]
                assert len(warnings) == 2 and all("Warning" in w and "DWARF" in w for w in warnings), submitted
                assert logs(client.script('console.log(m.Packet.$size, m.fromDwarf("Packet").$size > 4);')) == [[4, True]]
            repeat = client.script(declaration)
            assert not any(r["value"].get("code") == "CDEF_MISMATCH" for r in repeat["output"]), repeat
            reply = client.script("""
                const t = dbg.thread(dbg.pid);
                const sum = await t.function("fixture_sum");
                const p = await m.globalVar("packet");
                const n: number = (await sum(7,12)).$read();
                console.log(p.count.$read(), n, (await t.evalAllowTargetCalls("fixture_sum(30,-1)")).value);
                console.log(await fmt.gdb("call fixture_sum($a,9)", {a: 6}));
            """, result_wait_ms=5000)
            assert logs(reply) == [[3, 19, 29], ["15"]] and reply["paused_threads"] == [pid], reply
            client.script('console.log((await m.globalVar("packet")).length.$read());', invalid=True)
            client.script('const f = await dbg.thread(dbg.pid).function("fixture_sum"); await f("bad",1);', invalid=True)
            client.script('await fmt.gdb("p fixture_sum(7,12)");', invalid=True)
            client.script('await fmt.gdb("call fixture_sum(7,12); p 42");', invalid=True)
            client.script('m.cdef("extern long packet;");', invalid=True)
            layout, field, returns = output(client.tool("gdb", command="ptype Packet; p packet.count; whatis fixture_sum(1,2)"))
            assert "int count" in layout and field == "3" and returns == "int"
            assert "m.cdef" in str(output(client.tool("gdb", command="help call")))
            called = client.tool("gdb", command="call fixture_sum(7,9)")
            assert output(called) == ["16"] and called["paused_threads"] == [pid], called
        finally:
            client.script("await dbg.kill();")
            owned.remove(pid)


def validate_native_gdb(client, fixture, owned):
    def output(reply):
        return [r["value"]["text"] for r in reply["output"] if r["value"]["kind"] == "fmt"]

    def gdb(cmd):
        return output(client.tool("gdb", command=cmd))

    pid = client.tool("run", pause=True, path=fixture, arg=["frame-fields"])["result"]["pid"]
    owned.add(pid)
    client.tool("gdb", command="c; bt", error=True)
    # An exec stop and an explicit TID still give the MCP tool no stepping authority.
    pc = gdb("set $guard=0; p/x $pc")
    assert len(pc) == 1 and int(pc[0], 16) != 0, pc
    denied = client.tool("gdb", command=f"set $guard=1; thread {pid}; ni", error=True)
    assert "t.nexti()" in denied["error"] and not denied["output"], denied
    assert gdb("p/x $pc; p $guard") == [pc[0], "0"]
    proc = gdb("info proc; info proc cmdline; info proc cwd; info proc exe; info proc status; info proc stat; info proc files; show args")
    assert f"process {pid}" in proc[0] and "frame-fields" in proc[1] and "cwd =" in proc[2], proc
    assert "exe =" in proc[3] and "Name:" in proc[4] and str(pid) in proc[5], proc
    assert "FD  File" in proc[6] and "frame-fields" in proc[7], proc
    start = int(gdb("x/xb packet")[0].split(":")[0], 16)
    assert "session_fixture.c" in "\n".join(gdb("info sources session_fixture[.]c$"))
    # Query a function that has no frame on this stack yet.
    scope = gdb("info scope fixture_stop")[0]
    assert "argument argument: Packet *" in scope and "local local:" not in scope, scope
    assert "local local:" in gdb("info scope frame_inner")[0]
    source_lines = Path(__file__).with_name("session_fixture.c").read_text().splitlines()
    inner_line = next(i for i, text in enumerate(source_lines, 1) if "/* fixture_scope_inner */" in text)
    inner = gdb(f"info scope session_fixture.c:{inner_line}")[0]
    assert "local value:" in inner and re.search(r"argument value: int, .+ \(shadowed\)", inner), inner
    assert "LookupFixtureType" in "\n".join(gdb("info types ^LookupFixtureType$"))
    assert hex(start) in gdb("find/b packet,+4,3,0")[0]
    assert "not found" in gdb("find/b packet,+2,0xff")[0]
    for run in (gdb, lambda cmd: output(client.script(f"await fmt.gdb({json.dumps(cmd)});"))):
        invalid = run("info functions [")
        assert invalid[0].startswith("Error: regex parse error"), invalid
        rows = run("info functions ^missing_fn$; info function ^fixture_stop$; info variables ^missing_var$; info variables ^packet$")
        assert len(rows) == 4, rows
        assert rows[0].startswith('No function symbols matched "^missing_fn$".') and "Search the source" in rows[0], rows
        assert rows[1].endswith("  fixture_stop"), rows
        assert rows[2] == 'No variable symbols matched "^missing_var$".', rows
        assert rows[3].endswith("  packet"), rows
        rows = run("ptype aidbg_missing_type; p &aidbg_missing_symbol; p/d 7")
        assert len(rows) >= 3 and all(row.startswith("Error:") for row in rows[:2]) and rows[-1] == "7", rows
    clear_id = logs(client.script('console.log(dbg.softwareBreakpoint("fixture_stop").id);'))[0][0]
    gdb("clear fixture_stop")
    client.tool("gdb", command=f"enable {clear_id}", error=True)
    reverse = gdb(f"x/-2xb {start + 2}; x")
    assert all(int(line.split(":")[0], 16) == start for line in reverse), reverse
    gdb("x/s packet")
    client.tool("gdb", command="x/-2s packet", error=True)
    # The little-endian length field begins with 03 00.
    assert int(gdb("x/xb")[0].split(":")[0], 16) == start + 2
    # Script-created points remain manageable through GDB.
    point = logs(client.script('console.log(dbg.softwareBreakpoint("fixture_stop").id);'))[0][0]
    denied = client.tool("gdb", command=f"disable {point}; set sch on", error=True)
    assert "withPauseAll" in denied["error"], denied
    assert " enabled " in gdb("info breakpoints")[0]
    gdb(f"disable {point}; set sch off")
    state = output(client.script('await fmt.gdb("show sch; info breakpoints");'))
    assert '"off"' in state[0] and "disabled" in state[1].lower(), state
    client.script(f'await fmt.gdb("enable {point}; delete {point}");')
    client.script(RUN_TO + 'await runTo("fixture_stop");')
    stopped = client.script('console.log((await dbg.thread(dbg.pid).eval("local.length", {frame: 1})).value);')
    assert logs(stopped) == [[17]], stopped
    assert not any(row["value"].get("action") == "evalRunning" for row in stopped["output"]), stopped
    variables = client.script("""
        const t = dbg.thread(dbg.pid);
        const x = await t.localVar("local", {frame:1});
        const y = await t.localVar("local", {frame:2});
        x.$readBytes().fill(0);
        console.log(x.length.$read(), y.$toJS().length, x.tail[1].$read(), x.flag.$read(),
                    x.$format().includes("17"));
        try { x.length.$write(8); } catch (e) { console.log(String(e).includes("read-only")); }
        try { x.length = 8; } catch (e) { console.log(String(e).includes("read-only")); }
        try { await m.globalVar("local"); } catch (e) { console.log(String(e).includes("localVar")); }
        const lookup = async (name:string) => (await m.globalVar(name)).length.$read();
        console.log(await lookup("packet"), (await m.globalVar("packet")).node.$deref().value.$read());
    """)
    assert logs(variables) == [[17,42,0,0,True],[True],[True],[True],[3,12]], variables
    assert variables["paused_threads"] == [pid], variables
    client.script('const p=await m.globalVar("packet"); console.log(p.lenght.$read());', invalid=True)
    # A script can parse exactly the register text printed by this call.
    reply = client.script(r'''
        const reg = dbg.arch === "x86_64" ? "$rdi" : "$x0";
        const text: string = await fmt.gdb("p/x " + reg);
        const address = BigInt(text.trim().split(/\s+/)[0]);
        const silent = await fmt.gdb("set scheduler-locking replay");
        const batch = await fmt.gdb("p/d 7; p aidbg_missing_symbol\np/d 9");
        console.log(String(address), silent, batch);
    ''')
    printed = output(reply)
    assert len(printed) == 4 and int(printed[0], 16) == start, reply
    assert printed[1] == "7" and printed[2].startswith("Error:") and printed[3] == "9", reply
    assert logs(reply) == [[str(start), "", "\n".join(printed[1:])]], reply
    threads = gdb("info threads")[0]
    comm = Path(f"/proc/{pid}/comm").read_text().rstrip("\n")
    assert f'* {pid} "{comm}"' in threads and "fixture_stop" in threads and "session_fixture.c:" in threads, threads
    source = gdb("info source")[0]
    assert all(label in source for label in ("Compilation unit:", "Compilation directory:", "Producer:", "Language:", "Debug format: DWARF")), source
    original = re.search(r"^Source path: (.+)$", source, re.M).group(1)
    assert original.endswith("session_fixture.c"), source
    prefix = str(Path(original).parent)
    changed = gdb(f"set substitute-path {prefix} /test-remap; info source")
    assert "Source path: /test-remap/session_fixture.c" in changed[-1], changed
    restored = gdb(f"unset substitute-path {prefix}; info source")
    assert restored[-1] == source, restored
    assert "No substitution rule for" in gdb(f"unset substitute-path {prefix}")[0]
    gdb("set substitute-path /a /b; set substitute-path /c /d")
    assert gdb("unset substitute-path; show substitute-path") == ["No substitution rules."]
    args = gdb("info args ^arg; info args ^missing$")
    assert "argument:" in args[0] and "No matches." in args[1], args
    first, second, previous, repeated, current = gdb("list .; list; list -; list +; list .")
    assert previous == first == current and second == repeated, (first, second, previous)
    numbers = lambda page: [int(n) for n in re.findall(r"^(\d+)  ", page, re.M)]
    assert numbers(first)[-1] + 1 == numbers(second)[0], (first, second)
    rows = gdb("frame 1; p &local; p $pc == 0")
    assert rows[1].startswith("0x") and rows[2] == "0", rows
    assert str(pid) in gdb("thread")[0]
    rows = gdb("thread apply all info args ^arg; thread apply all p $pc != 0")
    assert rows[0] == f"Thread {pid}:" and "argument:" in rows[1] and rows[-1] == "1", rows
    gdb("thread apply all p missing_aidbg_local")
    assert "17" == gdb("p local.length")[0]  # restored the caller even on lookup failure
    locals_rows = gdb("info locals ^loc; info locals ^missing$")
    assert "local:" in locals_rows[0] and "No matches." in locals_rows[1], locals_rows
    frame = output(client.script('await fmt.frame(); await fmt.gdb("p local.length");'))
    assert "#1" in frame[0] and frame[1] == "17", frame
    client.script("await dbg.kill();")
    owned.remove(pid)
    assert '"off"' in gdb("show sch")[0]


def validate_disabled_gdb(client, pid):
    groups = {
        "backtrace": ["interrupt", "interr"],
        "t.step()": ["step", "s"],
        "t.stepi()": ["stepi 2", "si"],
        "t.next()": ["next", "n"],
        "t.nexti()": ["nexti", "ni 2"],
        "t.until(": ["until missing_symbol", "u", "unt"],
        "t.finish()": ["finish", "fini"],
        "dbg.softwareBreakpoint": ["break", "b main", "br main", "tbreak missing_symbol", "tb"],
        "dbg.hardwareBreakpoint": ["hbreak main", "hb"],
    }
    for hint, commands in groups.items():
        for cmd in commands:
            reply = client.rpc("tools/call", name="gdb", arguments={"command": cmd})
            message = reply["content"][0]["text"]
            assert reply["isError"] and all(part in message for part in
                ("AI tools", "watchdog", "must use script_run", hint)), (cmd, reply)
        # Type-check the example from the actual error, including API names.
        message = client.tool("gdb", command=commands[0], error=True)["error"]
        sample = message.split("\n", 1)[1]
        script = client.script(f"""
            async function example() {{ {sample} }}
            try {{ await fmt.gdb({json.dumps(commands[0])}); }}
            catch (e) {{ console.log(String(e)); }}
        """)
        assert hint in logs(script)[0][0] and not script["paused_threads"], script
    # A rejected batch must not change settings or run a preceding command.
    result = client.tool("gdb", command=f"set next-fallback scratchpad; info threads\nthread {pid}; ni; bt", error=True)
    assert "t.nexti()" in result["error"] and not result["output"], result
    assert "software" in str(client.tool("gdb", command="show next-fallback")["output"])
    for cmd in ["c; si", "if 0; thread apply all si; end", "thr app all stepi"]:
        denied = client.tool("gdb", command=cmd, error=True)
        assert "t.stepi()" in denied["error"] and not denied["output"], denied
    assert "No matching commands" in str(client.tool("gdb", command="apropos ^stepi$")["output"])
    help_text = client.tool("gdb", command="help si")["output"][0]["value"]["text"]
    assert "AI tools" in help_text and "t.stepi()" in help_text, help_text
    for mode in ("on", "step", "st"):
        cmd = f"set next-fallback scratchpad; info threads; if 0; set sched {mode}; end"
        denied = client.tool("gdb", command=cmd, error=True)
        assert "withPauseAll" in denied["error"] and not denied["output"], denied
        assert "software" in str(client.tool("gdb", command="show next-fallback")["output"])
        script = client.script(f'try {{ await fmt.gdb("set scheduler-locking {mode}"); }} catch(e) {{ console.log(String(e)); }}')
        assert "withPauseAll" in logs(script)[0][0], script
    for mode in ("off", "replay"):
        result = client.tool("gdb", command=f"set scheduler-locking {mode}; show scheduler-locking")
        assert '"off"' in str(result["output"]) and not result["paused_threads"], result
    assert not client.tool("status")["paused_threads"]


def validate_presentation(client, fixture, owned):
    result = client.tool("run", path="/bin/sleep", arg=["30"], pause=False)
    pid = result["result"]["pid"]
    owned.add(pid)
    assert result["result"]["state"] == "running" and not result["paused_threads"], result
    assert "State: running" in client.tool("status")["result"]
    partial = client.web_snapshot(stop_timeout_ms=0)["result"]
    assert partial["consistency"] == "partial" and partial["threadCount"] == 1, partial
    assert not partial["threads"] and any(row.get("tid") == pid for row in partial["incomplete"]), partial
    snapshot = client.web_snapshot()
    assert not snapshot["paused_threads"] and snapshot["result"]["threads"], snapshot
    validate_disabled_gdb(client, pid)
    assert not client.tool("status")["paused_threads"]
    client.script('await dbg.kill(15); fmt.print("released"); console.log("released");')
    owned.remove(pid)

    with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE, text=True) as target:
        try:
            assert target.stdout.readline().strip() == "ready"
            attached = client.tool("attach", pid=target.pid)
            assert attached["result"]["state"] == "running" and not attached["paused_threads"], attached
            status = client.tool("status")
            assert "Attached: true" in status["result"] and "State: running" in status["result"], status
            relocated = client.tool("script_run", result_wait_ms=3000, src="""
                const rows = dbg.disassemble("event_fixture",128);
                const row = rows.find(row => row.references.some(ref =>
                    ref.plt && ref.kind === "branch_target" && ref.requested === "puts"));
                const ref = row?.references.find(ref =>
                    ref.plt && ref.kind === "branch_target" && ref.requested === "puts");
                if (!row || !ref?.resolved || ref.resolvedAddress === undefined ||
                    !ref.resolvedModule || ref.resolvedOffset === undefined) {
                    throw new Error("runtime PLT binding unavailable");
                }
                console.log(ref.resolved, ref.resolvedModule.split("/").pop(),
                            "0x" + ref.resolvedOffset.toString(16), "0x" + ref.resolvedAddress.toString(16),
                            dbg.symbolAt(ref.resolvedAddress)?.module?.path === ref.resolvedModule);
                fmt.disassemble(row.address, 1);
                await fmt.gdb("disassemble /r 0x" + row.address.toString(16) + ",+" + row.bytes.length);
                fmt.disassemble(ref.address, 5);
            """)
            assert relocated["result"]["status"] == "completed", relocated
            [[name, module, offset, address, same_module]] = logs(relocated)
            formatted = [row["value"]["text"] for row in relocated["output"] if row["value"]["kind"] == "fmt"]
            assert same_module and len(formatted) == 3, relocated
            assert all(f"resolved: {name}@{module}+{offset}<{address}>" in text
                       for text in formatted), relocated
            assert all("<puts@plt>" in text for text in formatted[:2]), relocated
            detached = client.tool("gdb", command="detach")
            assert detached["result"]["status"] == "completed", detached
        finally:
            target.kill()

    launched = client.tool("run", pause=True, path=fixture, arg=[])
    pid = launched["result"]["pid"]
    owned.add(pid)
    assert launched["result"]["state"] == "paused" and launched["paused_threads"] == [pid], launched
    unresolved = client.script("""
        const call = dbg.disassemble("event_fixture", 128).find(row => row.references.some(ref =>
            ref.plt && ref.kind === "branch_target" && ref.requested === "puts"));
        if (!call) throw new Error("PLT stub unavailable");
        fmt.disassemble(call.address, 1);
    """)
    formatted = next(row["value"]["text"] for row in unresolved["output"] if row["value"]["kind"] == "fmt")
    assert "<puts@plt>" in formatted and "resolved:" not in formatted, unresolved
    reply = client.tool("script_run", result_wait_ms=3000, src="""
        const Packet = m.fromDwarf("Packet");
        const packetSymbol = await dbg.findSymbol("packet");
        if (Packet !== m.fromDwarf("Packet") || packetSymbol === null) throw new Error("DWARF identity");
        if (dbg.symbolAt(packetSymbol.address)?.name !== "packet") throw new Error("symbolAt");
        const integer = m.i32().value(42);
        if (integer.$toJS() !== 42 || `${integer}` !== "42") throw new Error("scalar presentation");
        const custom = m.i32().withFormatter(value => "value=" + value.$read());
        if (custom.value(42).$format() !== "value=42" || custom.value(42).$toJS() !== 42) {
            throw new Error("formatter changed conversion");
        }
        const value = Packet.at(packetSymbol.address);
        const same = value.$asType(m.u8());
        if (same.$address() !== packetSymbol.address) throw new Error("reinterpretation");
        const before: { age: number; self?: unknown } = {age:20};
        const after: { age: number; self?: unknown } = {age:21};
        before.self = before;
        after.self = after;
        fmt.diff(before,after);
        await fmt.address(packetSymbol.address + BigInt(Packet.offsetOf("node")));
        const point = dbg.softwareBreakpoint("fixture_stop",null);
        await fmt.gdb("disable " + point.id);
        await fmt.gdb("enable " + point.id);
        await fmt.gdb("delete " + point.id);
        fmt.status();
        await fmt.snapshot();
        await fmt.gdb("info threads");
    """)
    assert reply["result"]["status"] == "completed", reply
    formatted = [row["value"]["text"] for row in reply["output"] if row["value"]["kind"] == "fmt"]
    assert any("age: 20 -> 21" in text for text in formatted), formatted
    assert any("Snapshot" in text for text in formatted), formatted
    assert any(("Type: Packet" in text or "Type: struct Packet" in text) and "Member: node" in text
               for text in formatted), formatted
    assert reply["paused_threads"] == [pid], reply
    disassembly = client.tool("gdb", command="disassemble fixture_sum")
    assert disassembly["result"]["status"] == "completed", disassembly
    def formatted(command):
        response = client.tool("gdb", command=command)
        assert response["result"]["status"] == "completed", response
        return [r["value"]["text"] for r in response["output"] if r["value"]["kind"] == "fmt"]

    rows = formatted("x/3i fixture_sum")[0].splitlines()
    assert len(rows) == 3 and all(re.match(r"0x[0-9a-f]+  \S", row) for row in rows), rows
    first = formatted("x/2xh packet")[0]
    continued = formatted("x")[0]
    assert int(continued.split(":")[0],16) == int(first.split(":")[0],16) + 4
    assert len(formatted("p/x &packet; disas /r fixture_sum,+1")) == 2
    first_instruction = int(rows[1].split()[0], 16) - int(rows[0].split()[0], 16)
    source = formatted(f"disas /s fixture_sum,+{first_instruction}")[0]
    assert "session_fixture.c:" in source, (rows, source)
    assert "node" in formatted("ptype Packet")[0]
    client.script("await dbg.kill(15);")
    owned.remove(pid)


def validate_session_extensions(client, fixture, owned):
    client.script("export const value = 1;", invalid=True)
    client.script('"I know this is a no-op script"; export const allowedNoOp = 1;')
    client.script("Promise.resolve(1);", invalid=True)
    assert logs(client.script("const pending = Promise.resolve(7); console.log(await pending);")) == [[7]]
    assert logs(client.script("Promise.resolve(2).then(n => console.log(n));")) == [[2]]
    client.script("Promise.all([sleep(0), sleep(1)]);", invalid=True)
    assert logs(client.script("""
        const first = Promise.resolve(7), tasks = [first, Promise.resolve(8)];
        const [a,b] = await Promise.all(tasks);
        const win = await Promise.race([Promise.resolve(a), sleep(1)]);
        const any = await Promise.any([Promise.reject("ignore"), Promise.resolve(b)]);
        const [ok, bad] = await Promise.allSettled([Promise.resolve(9), Promise.reject("expected")]);
        if (ok.status === "fulfilled" && bad.status === "rejected")
            console.log(win, any, ok.value, String(bad.reason));
        await sleep(2);
    """)) == [[7, 8, 9, "expected"]]

    source = f"""
        import {{ accessSync, readFileSync, statSync }} from "node:fs";
        import {{ access, readFile, readdir }} from "node:fs/promises";
        import path from "node:path";
        const file = path.resolve({json.dumps(fixture)});
        accessSync(file);
        await access(file);
        const files = await readdir(path.dirname(file));
        const bytes = readFileSync(file);
        const sameBytes = (await readFile(file))[0] === bytes[0];
        console.log(path.basename(file), statSync(file).isFile(), bytes[0], sameBytes, files.includes(path.basename(file)));
    """
    reply = client.script(source)
    output = logs(reply)
    if reply["running_scripts"]:
        output += logs(await_state(client, lambda state: not state["running_scripts"]))
    assert output == [[Path(fixture).name, True, 127, True, True]], reply

    client.script('dbg.setForkPolicy("parent");')
    pid = client.tool("run", pause=True, path=fixture, arg=["child"])["result"]["pid"]
    owned.add(pid)
    table = client.tool("shell", command=f"ps -L -p {pid} -o pid=,tid=,args=")["result"]["stdout"]
    assert table.split()[:2] == [str(pid), str(pid)] and table.split()[-1] == "child", table
    context = client.web_snapshot(tid=pid, context=True)["result"]["context"]
    assert context["TracerPid"] > 0 and context["Threads"] == 1 and "0" in context["fd"]
    reply = client.script("""
        const calls: import("aidbg").SyscallCaught[] = [];
        dbg.catchSyscall(dbg.pid, "both", hit => {
            calls.push(hit);
            if (calls.length === 2) {
                const [entry,exit] = calls;
                console.log(entry.phase,exit.phase,entry.number === exit.number,exit.result !== undefined);
                dbg.catchSyscall(dbg.pid, null);
            }
        });
        const done = createCompletion();
        dbg.softwareBreakpoint("fixture_stop", async () => {
            console.log((await m.typeOfVar("packet"))?.$size === m.fromDwarf("Packet").$size,
                        await m.typeOfVar("no_such_var") === undefined);
            done.complete();
        });
        await fmt.gdb("continue");
        if (!await done.wait(3000)) throw Error("missed fixture_stop");
        await dbg.waitExit(3000);
    """)
    output = logs(reply)
    if reply["running_scripts"]:
        final = await_state(client, lambda state: not state["running_scripts"])
        assert not any(row["value"]["kind"] == "script_error" for row in final["output"]), final
        output += logs(final)
    assert output == [["entry", "exit", True, True], [True, True]], (reply, output)
    owned.remove(pid)


def validate_inline_frames(client, fixture, owned):
    pid = client.tool("run", pause=True, path=fixture, arg=["inline"])["result"]["pid"]
    owned.add(pid)
    reply = client.tool("script_run", result_wait_ms=5000, src=RUN_TO + """
        await runTo("fixture_stop");
        const frames = await dbg.thread(dbg.pid).backtrace();
        const inline = frames.flatMap(frame => frame.inlineFrames ?? [])
            .find(frame => frame.symbol === "inline_scope_probe");
        if (!inline) throw new Error(dbg.stringify(frames));
        console.log(inline.callFile?.endsWith("session_fixture.c"), (inline.callLine ?? 0) > 0);
    """)
    assert reply["result"]["status"] == "completed" and logs(reply) == [[True, True]], reply
    client.script("await dbg.kill();")
    owned.remove(pid)


def validate_spec03(client, fixture, owned):
    pid = client.tool("run", pause=True, path=fixture, arg=["memory"])["result"]["pid"]
    owned.add(pid)
    reply = client.script(RUN_TO + """
        m.cdef(`
            struct Manual {
                unsigned ack:1, req:4, :3;
                uint8_t unused[3];
                union { uint32_t ipv4; uint8_t ipv6[16]; };
                enum { OK=1, ERR=2 } type;
                _Alignas(16) void *ptr;
            };
            #pragma pack(push, 1)
            struct Packed {uint8_t kind; _Alignas(16) uint32_t length;};
            struct Zero {char a; unsigned field:30, :0; char b;};
            #pragma pack(push, 2)
            struct Pair2 {char a; _Alignas(uint64_t) uint32_t b;};
            #pragma pack(pop)
            struct Restored {char a; uint64_t b;};
            #pragma pack(pop)
            struct Unnamed {char a; unsigned :31; char b;};
            union ZeroUnion {unsigned :0; char a;};
            enum Reply {ANSWER=42};
        `);
        const Type = m.Manual, packed = m.Packed, zero = m.Zero, unnamed = m.Unnamed, union = m.ZeroUnion;
        const actual = [Type.$size, Type.$align, Type.offsetOf("unused"), Type.offsetOf("ipv4"),
            Type.offsetOf("type"), Type.offsetOf("ptr"), packed.$size, packed.$align, packed.offsetOf("length"),
            zero.$size, zero.$align, zero.offsetOf("b"), unnamed.$size, unnamed.$align, unnamed.offsetOf("b"),
            union.$size, union.$align,
            m.Pair2.$size, m.Pair2.$align, m.Pair2.offsetOf("b"),
            m.Restored.$size, m.Restored.$align, m.Restored.offsetOf("b")];
        const abi = m.array(m.u32(), actual.length).at((await dbg.requireSymbol("spec03_layout")).address);
        for (let i = 0; i < actual.length; i++) if (abi[i].$read() !== actual[i]) throw new Error("layout mismatch at " + i + ": " + actual[i] + " vs " + abi[i].$read());
        if (Type.offsetOf("ipv6[3]") !== 7 || Type.layout().includes("$anonymous")) throw new Error("layout");
        await runTo("fixture_stop");
        const address = (await dbg.requireSymbol("spec03_packet")).address;
        const {resources} = dbg;
        if (!resources.fds().items.some(item => item.fd === 1) || !resources.fd(1).target ||
            !resources.fd(2147483647).issues?.length) throw Error("fd resources");
        const map = resources.mapping(address,{pages:true});
        if (resources.mapping(0n) !== null) throw Error("missing mapping must return null");
        if (!map?.permissions.includes("w") || !map.pages?.Rss) throw Error("mapping sample");
        const sample = resources.pressure();
        const delta = resources.pressure(dbg.pid,sample).delta;
        if (delta?.cpuRunNs == null || (sample.swapInDelayNs != null ? delta.swapInDelayNs == null :
            !sample.issues.some(s => s.includes("taskstats")))) throw Error(dbg.stringify(sample));
        const ipc = resources.ipc();
        const locks = resources.locks(1);
        if (!ipc.namespace || !ipc.sharedMemory || !ipc.messageQueues || !ipc.semaphores ||
            !locks.inode || !resources.locks(2147483647).issues.length) throw Error(dbg.stringify({ipc,locks}));
        const process = resources.context();
        if (!process.namespaces?.mnt || !process.limits?.["Max open files"] || !process.fdCount ||
            !resources.thread(dbg.pid).state) throw Error("process resource sample");
        const global = await dbg.requireSymbol("global_context");
        const locator = m.storageLocation(global.address);
        const raw = m.fromDwarf("Header");
        const identity = m.dwarfIdentity(raw)!;
        const refined = m.refineType(raw,identity,{type:m.Reply});
        if (m.fromDwarf("Header") !== refined || !refined.at(global.address).$format().includes("ANSWER")) throw Error("DWARF identity");
        const base = m.annotate({buildId:locator.buildId,symbol:"global_context"},m.u32());
        if (base !== global.address || m.storageAt(base)?.$format() !== "42" ||
            (await m.typeOfVar("global_context"))?.$size !== 4 || !dbg.symbolAt(base)?.annotation) throw Error("annotation precedence");
        if (m.annotate(locator,m.i32()) !== base) throw Error("ELF offset rule");
        let stale = false;
        try { m.annotate({...locator,buildId:"00112233"},m.u32()); } catch { stale = true; }
        if (!stale) throw Error("old build ID accepted");
        const value = Type.at(address);
        if (Type.fromField("type", address + BigInt(Type.offsetOf("type"))).ack.$read() !== 1) throw Error("fromField");
        const flexValue = m.fromDwarf("FlexibleRecord").at((await dbg.requireSymbol("flexible_record")).address) as import("aidbg").Value.Base;
        const flex = flexValue.$format();
        if (!flex.includes("count: 7") || !flex.includes("data: <array length unknown>")) throw Error(flex);
        const extended = (await m.typeOfVar("extended_number"))!;
        if (extended.$size !== 16 || !extended.layout().includes("long double")) throw Error(extended.layout());
        const wide = (await m.typeOfVar("wide_character"))!.at((await dbg.requireSymbol("wide_character")).address) as import("aidbg").Value.Base;
        if (wide.$format({wchar:"character"}) !== '"λ"' || wide.$format() !== "955") throw Error(wide.$format());
        const atomic = (await m.typeOfVar("atomic_counter"))!.at((await dbg.requireSymbol("atomic_counter")).address) as import("aidbg").Value.Base;
        if (atomic.$format() !== "19") throw Error(atomic.$format());
        if (value.ack.$read() !== 1 || value.req.$read() !== 13 || value.ipv4.$read() !== 0x12345678) throw new Error("read bits");
        const original = Type.$readBytes(address);
        value.req.$write(2);
        value.type.$write("ERR");
        if (Type.$readBytes(address)[0] !== 5 || value.type.$read() !== 2) throw new Error("write bits");
        Type.$writeBytes(address,original);
        const string = m.cStr().at((await dbg.requireSymbol("spec03_string")).address);
        if (string.$deref() !== "old") throw new Error("read C string");
        const chars = (await m.typeOfVar("spec03_text"))!.at((await dbg.requireSymbol("spec03_text")).address) as
            ReturnType<ReturnType<typeof m.char>["at"]>;
        if (chars.$format() !== '"old"' || chars.$format({maxStringLength: 2}) !== '"ol" … (truncated)') {
            throw new Error("character array formatting");
        }
        const bounded = m.array(m.char(), 3).at((await dbg.requireSymbol("spec03_text")).address);
        if (bounded.$format() !== '"old"') throw new Error("unterminated character array");
        const statusAddress = (await dbg.requireSymbol("spec03_status")).address;
        const status = m.fromDwarf("enum Spec03Status").at(statusAddress);
        if (status.$format() !== "SPEC03_NEGATIVE" || status.$format({enums:"raw"}) !== "-3") {
            throw new Error("DWARF enum formatting");
        }
        dbg.memory.writeInt32(statusAddress, 12);
        if (status.$format() !== "12") throw new Error("unknown enum value");
        if (!string.$writeContents("中文").warning || string.$deref() !== "中文") throw new Error("long C string write");
        const edge = m.cStr().at((await dbg.requireSymbol("spec03_edge")).address);
        let failed = false;
        try { edge.$writeContents("1234"); } catch { failed = true; }
        if (!failed) throw new Error("write into protected page");
        const discovered = (await m.findTypes("Spec03Packet"));
        if (!discovered.some(row => row.size === Type.$size && row.module)) throw new Error("type discovery");
        if (discovered.some(row => row.name === "Spec03Packet_function")) throw new Error("function in type discovery");
        const variableName: string = ["spec03", "packet"].join("_");
        if ((await m.typeOfVar(variableName))?.$size !== Type.$size) throw new Error("dynamic variable type");
        console.log(actual);
    """)
    output = logs(reply)
    if reply["running_scripts"]:
        final = await_state(client, lambda row: not row["running_scripts"])
        assert not any(row["value"]["kind"] == "script_error" for row in final["output"]), final
        output += logs(final)
    assert len(output) == 1 and output[0][0][:9] == [48, 16, 1, 4, 20, 32, 5, 1, 1], (reply, output)
    connection = client.script("""
        m.cdef("struct Wrap {struct fixture_conn *conn;};");
        const Conn = m.fixture_conn;
        if (m.Wrap.field("conn").pointee().$size !== Conn.$size) throw Error("mixed cdef and DWARF");
        const v = Conn.at((await dbg.requireSymbol("fixture_connection")).address);
        console.log(v.rbytes.$read(), v.queue.$deref().count.$read(),
            m.fromDwarf("struct fixture_conn").offsetOf("rbytes"),
            (await m.typeOfVar("fixture_connections"))?.$size,
            (await m.findTypes("fixture_conn", {exact:true})).length,
            (await m.findTypes("fixture_conflict", {exact:true})).length);
    """)
    assert logs(connection) == [[36, 4, 16, 8, 1, 2]], connection
    client.script("await dbg.kill();")
    owned.remove(pid)

    pid = client.tool("run", pause=True, path=fixture, arg=["output"])["result"]["pid"]
    owned.add(pid)
    reply = client.script("""
        const pid = dbg.pid;
        if (!(await dbg.process.waitOutput({pid, timeoutMs:0})).timedOut) throw new Error("output timeout");
        await fmt.gdb("continue");
        let stdout = "", stderr = "";
        for (;;) {
            const chunk = await dbg.process.waitOutput({timeoutMs:2000});
            if (chunk.timedOut) throw new Error("output timeout");
            stdout += chunk.stdout;
            stderr += chunk.stderr;
            if (chunk.exitCode !== undefined) {
                console.log(stdout, stderr, chunk.exitCode);
                break;
            }
        }
    """)
    output = logs(reply)
    if reply["running_scripts"]:
        final = await_state(client, lambda row: not row["running_scripts"])
        assert not any(row["value"]["kind"] == "script_error" for row in final["output"]), final
        output += logs(final)
    assert output == [["stdout tail\n", "stderr tail\n", 39]], (reply, output)
    owned.remove(pid)

    previous = client.tool("run", pause=True, path=fixture, arg=["output"])["result"]["pid"]
    owned.add(previous)
    waiter = client.script("""
        await fmt.gdb("continue");
        const exit = await dbg.waitExit(2000);
        if (exit.kind !== "exit" || exit.reason !== "code" || exit.code !== 39) throw new Error("exit");
    """)
    if waiter["running_scripts"]:
        waiter = await_state(client, lambda row: not row["running_scripts"])
    assert not any(row["value"]["kind"] == "script_error" for row in waiter["output"]), waiter
    owned.remove(previous)
    switched = client.tool("run", pause=True, path=fixture, arg=["child"])["result"]
    owned.add(switched["pid"])
    assert switched["released"] == [previous], switched
    archived = client.script(f"""
        const result = await dbg.process.waitOutput({{pid:{previous}, timeoutMs:0}});
        console.log(result.released, result.stdout, result.stderr, result.exitCode);
    """)
    assert logs(archived) == [[True, "stdout tail\n", "stderr tail\n", 39]], archived
    client.script("await dbg.kill();")
    owned.remove(switched["pid"])


def validate_stripped_cfi(client, binary, debug_image, owned):
    pid = client.tool("run", pause=True, path=binary, arg=["child"])["result"]["pid"]
    owned.add(pid)
    result = client.script(RUN_TO + """
        await runTo("fixture_stop");
        const frames = await dbg.thread(dbg.pid).backtrace(4);
        console.log(frames.length >= 2, frames[1].unwindMethod,
                    frames[0].missingDebugSections?.includes(".symtab"),
                    frames[0].missingDebugSections?.includes(".debug_info"));
    """)
    output = logs(result)
    if result["running_scripts"]:
        final = await_state(client, lambda row: not row["running_scripts"])
        assert not any(row["value"]["kind"] == "script_error" for row in final["output"]), final
        output += logs(final)
    assert output == [[True, "cfi", True, True]], (result, output)
    no_dwarf = client.script("""
        const address = (await dbg.requireSymbol("fixture_stop")).address;
        const moduleStart = dbg.mappings().find(row => row.offset === 0n &&
            row.name.endsWith("/stripped-fixture"))!.start;
        const hit = dbg.symbolAt(moduleStart);
        console.log(await m.typeOfVar("spec03_packet") === undefined,
                    hit?.match, hit?.offset, hit?.name, dbg.symbolAt(address)?.match);
    """, result_wait_ms=5000)
    assert logs(no_dwarf) == [[True, "module", "0", None, "exact"]], no_dwarf
    isolated = client.script(f"""
        const types = dbg.loadDwarfTypes({json.dumps(debug_image)});
        const T = await types.fromDwarf("Spec03Packet");
        const s = await dbg.requireSymbol("stripped-fixture!spec03_packet");
        console.log(T.at(s.address).ipv4.$read(), (await m.findTypes("Spec03Packet")).length,
                    await dbg.findSymbol("manual_static_counter") === null,
                    await m.typeOfVar("spec03_packet") === undefined);
    """, result_wait_ms=5000)
    assert logs(isolated) == [[0x12345678, 0, True, True]], isolated
    attached = client.script(f"""
        const address = (await dbg.requireSymbol("fixture_stop")).address;
        await dbg.attachDwarf({json.dumps(debug_image)});
        console.log((await dbg.addrToLine(address))?.file.endsWith("session_fixture.c"),
            (await m.findTypes("Spec03Packet")).some(row => row.module.endsWith("manual.debug")),
            await m.typeOfVar("spec03_packet") !== undefined);
    """, result_wait_ms=5000)
    assert logs(attached) == [[True, True, True]], attached
    manual = client.script("""
        const s = await dbg.requireSymbol("stripped-fixture!manual_static_counter");
        console.log(dbg.memory.readUint32(s.address), (await fmt.gdb("p manual_static_counter")).trim());
    """, result_wait_ms=5000)
    assert logs(manual) == [[42,"42"]], manual
    dwarf = client.script("""
        const Packet = m.fromDwarf("struct Spec03Packet");
        const packet = Packet.at((await dbg.requireSymbol("spec03_packet")).address);
        console.log(Packet.$size, Packet.offsetOf("ipv4"), packet.ipv4.$read());
    """, result_wait_ms=5000)
    assert logs(dwarf) == [[48, 4, 0x12345678]], dwarf
    symbols = subprocess.check_output(["nm", "-D", binary], text=True).splitlines()
    link_symbol = next(int(line.split()[0], 16) for line in symbols if line.endswith(" fixture_stop"))
    sections = subprocess.check_output(["readelf", "-WS", binary], text=True).splitlines()
    text_section = next(line.split() for line in sections if ".text" in line.split())
    link_text = int(text_section[text_section.index(".text") + 2], 16)
    relocated = client.script(f"""
        const address = (await dbg.requireSymbol("fixture_stop")).address;
        const bias = address - {link_symbol}n;
        await dbg.attachDwarf({json.dumps(debug_image)}, bias);
        const byBias = (await dbg.addrToLine(address))?.line;
        await dbg.attachDwarf({json.dumps(debug_image)}, {{".text": bias + {link_text}n}});
        console.log(byBias !== undefined && (await dbg.addrToLine(address))?.line === byBias);
    """, result_wait_ms=5000)
    assert logs(relocated) == [[True]], relocated
    client.script("await dbg.kill();")
    owned.remove(pid)


def validate_automatic_dwarf(client, binaries, debug_image, directory, owned):
    with_symtab = directory / "symtab-only"
    with_debuglink = directory / "linked-debug-fixture"
    subprocess.run(["objcopy", "--strip-debug", binaries[0], with_symtab], check=True)
    companion = directory / "companion.debug"
    companion.write_bytes(Path(debug_image).read_bytes())
    subprocess.run(["objcopy", f"--add-gnu-debuglink={companion}", binaries[1], with_debuglink], check=True)
    for path, expected in [(with_symtab, False), (with_debuglink, True)]:
        pid = client.tool("run", pause=True, path=str(path), arg=["child"])["result"]["pid"]
        owned.add(pid)
        result = client.tool("script_run", result_wait_ms=6000, src=RUN_TO + """
            await runTo("fixture_stop");
            const address = (await dbg.requireSymbol("fixture_stop")).address;
            const [resolved, repeated, missing] = await Promise.all(
                [address, address, 0n].map(pc => dbg.addrToLine(pc)));
            const module = dbg.mappings().find(row => row.start <= address && address < row.end)!.name!;
            const qualified = await dbg.requireSymbol(module + "!fixture_stop");
            const located = dbg.symbolAt(address);
            try {
                await dbg.requireSymbol("aidbg_symbol_that_does_not_exist");
                throw Error("expected missing symbol");
            } catch (error) {
                if (!String(error).includes("aidbg_symbol_that_does_not_exist") ||
                    !String(error).includes("dbg.findSymbol")) throw error;
            }
            const checks = await Promise.all(Array.from({length:24}, () => dbg.findSymbol("fixture_stop")));
            console.log(await m.typeOfVar("spec03_packet") !== undefined,
                resolved?.file === repeated?.file && resolved?.line === repeated?.line && missing === null,
                resolved === null ? false : resolved.file.endsWith("session_fixture.c") && resolved.line > 0,
                qualified.address === address && located?.name === "fixture_stop" &&
                    checks.every(row => row?.address === address),
                await dbg.findSymbol("aidbg_symbol_that_does_not_exist") === null);
        """)
        assert result["result"]["status"] == "completed" and logs(result) == [[expected, True, expected, True, True]], result
        assert not any(row["value"]["kind"] == "diagnostic" for row in result["output"]), result
        client.script("await dbg.kill();")
        owned.remove(pid)

def validate_variable_query_budget(client, binary, directory, owned):
    # Both the foreground scan and the background index have DIE budgets.
    # This DWARF4 unit contains more DIEs than either permits.
    abbrev = directory / "lookup-abbrev"
    info = directory / "lookup-info"
    large = directory / "lookup-budget-fixture"
    abbrev.write_bytes(bytes([1, 0x11, 1, 0, 0, 2, 0x24, 0, 0, 0,
                              3, 0x34, 0, 3, 8, 0, 0, 0]))  # variable with DW_FORM_string name
    unit = struct.pack("<HIB", 4, 0, struct.calcsize("P")) + b"\x01" + b"\x02" * 2_000_001
    unit += b"\x03aidbg_beyond_scan_limit\0\0"
    info.write_bytes(struct.pack("<I", len(unit)) + unit)
    subprocess.run(["objcopy", "--add-section", f".debug_info={info}",
                    "--add-section", f".debug_abbrev={abbrev}", binary, large], check=True)
    pid = client.tool("run", pause=True, path=str(large), arg=["child"])["result"]["pid"]
    owned.add(pid)
    result = client.tool("script_run", result_wait_ms=6000, src=RUN_TO + """
        await runTo("fixture_stop");
        if (await m.typeOfVar("aidbg_proven_absent") !== undefined) throw Error("unexpected variable");
        if ((await m.findTypes("LookupFixtureType", {exact:true})).length) throw Error("unexpected type");
        const start = Date.now();
        console.log(await m.typeOfVar("aidbg_beyond_scan_limit") === undefined, Date.now() - start, "continued");
    """)
    assert result["result"]["status"] == "completed", result
    assert logs(result)[0][0] is True and logs(result)[0][2] == "continued", result
    limits = [row["value"]["text"] for row in result["output"]
              if row["value"]["kind"] == "diagnostic" and "budget" in row["value"]["text"]]
    assert len(limits) == 1 and "aidbg_beyond_scan_limit" in limits[0], result
    print(f"typeOfVar foreground budget path: {logs(result)[0][1]} ms", flush=True)
    client.script("await dbg.kill();")
    owned.remove(pid)

def validate_xref(client):
    reply = client.script("""
        const nodes = await dbg.requireSymbol("nodes");
        const target = dbg.memory.readPointer(nodes.address);
        const pointers = dbg.memory.xref(target, {start:nodes.address, end:nodes.address+8n});
        console.log(pointers.kind, pointers.matches.length === 1 && pointers.matches[0] === nodes.address);
        const main = await dbg.requireSymbol("main");
        const stop = await dbg.requireSymbol("fixture_stop");
        const options = {instructionReferences:true as const, start:main.address,
                         end:main.address+BigInt(main.size!), limit:1};
        const page = dbg.memory.xref(stop.address, options);
        const next = dbg.memory.xref(stop.address, {...options,resumeFrom:page.nextAddress!});
        const first = page.matches[0], second = next.matches[0];
        console.log(page.kind, first.kind, first.function, first.sourceLine?.line !== undefined,
                    first.instruction < second.instruction, next.nextAddress);
    """, result_wait_ms=5000)
    assert logs(reply) == [["pointer_value", True],
                           ["instruction_reference", "branch_target", "main", True, True, None]], reply


def assert_raw_snapshot(result):
    assert result["symbolStatus"] == "deferred" and isinstance(result["snapshotId"], str) and result["snapshotId"]
    assert not result.get("modules") and not result.get("mappings")
    for thread in result["threads"]:
        assert thread["registers"] and thread["frames"], thread
        assert not thread.get("locals")
        for frame in thread["frames"]:
            assert frame["pc"] and frame["sp"], frame
            for field in ("symbol", "symbolMatch", "demangledName", "module", "file", "line",
                          "inlineFrames", "locals", "parameters", "unavailableLocals", "unavailableParameters"):
                assert not frame.get(field), (field, frame)


def assert_resolved_capture(raw, resolved):
    assert resolved["symbolStatus"] == "resolved", resolved.get("symbolStatus")
    assert resolved["snapshotId"] == raw["snapshotId"] and resolved["timestamp"] == raw["timestamp"]
    def identity(result):
        return [(t["tid"], t["registers"], t["frames"][0]["pc"], t["frames"][0]["sp"]) for t in result["threads"]]
    assert identity(resolved) == identity(raw), (resolved["snapshotId"], raw["snapshotId"])


def validate_deferred_snapshot(client, fixture, owned):
    pid = client.tool("run", pause=True, path=fixture, arg=["memory"])["result"]["pid"]
    owned.add(pid)
    stop = client.tool("script_run", result_wait_ms=10000, src=RUN_TO + '''
        await runTo("fixture_stop");
    ''')
    assert stop["result"]["status"] == "completed" and stop["paused_threads"] == [pid], stop
    snap_id = client.web_snapshot(frame_limit=2, thread_limit=1)["result"]["snapshotId"]
    shown = client.web_snapshot(snapshot_id=snap_id)["result"]
    limited = client.web_snapshot(frame_limit=2, thread_limit=1, danger_resolve_symbols_while_paused=True)["result"]
    assert logs(client.script('console.log(dbg.disassemble("fixture_stop", 1)[0].byteSource);')) == [["live"]]
    def frames(snap):
        return [f["pc"] for f in snap["threads"][0]["frames"]]

    assert len(frames(shown)) == 2 and frames(shown) == frames(limited)
    probe = client.script("""
        const snapshot = await dbg.snapshot({frameLimit:2,threadLimit:1,dangerResolveSymbolsWhilePaused:true});
        const thread = dbg.threads().find(t => t.tid === dbg.pid)!;
        console.log(snapshot.threads[0].frames.map(f => f.pc.toString(16)),
            (await thread.backtrace(2)).map(f => f.pc.toString(16)));
    """)
    assert logs(probe) == [[[pc[2:] for pc in frames(limited)]] * 2], probe
    gdb = client.rpc("tools/call", name="gdb", arguments={"command": "bt"})["content"][0]["text"]
    assert "fixture_stop" in gdb and "memory_fixture" in gdb, gdb
    for options in ({"frame_limit": 65}, {"frame_limit": 0}, {"thread_limit": 0}):
        assert client.web_snapshot(error=True, **options)["error"], options
    captured = client.web_snapshot()
    raw = captured["result"]
    assert_raw_snapshot(raw)
    snapshot_id = raw["snapshotId"]
    synced = client.web_snapshot(danger_resolve_symbols_while_paused=True)["result"]
    assert synced["symbolStatus"] == "synchronized", synced
    rich = synced["threads"][0]["frames"]
    caller = next(f for f in rich if f.get("symbol") == "memory_fixture")
    assert "storage" in caller["locals"], caller
    page = caller["locals"]["page"]
    address = int(page["address"], 0)
    moved = client.tool("script_run", result_wait_ms=10000, src=f"""
        const slot = {address}n;
        const old = dbg.memory.readUint64(slot);
        dbg.memory.writeUint64(slot,old+1n);
        await dbg.thread(dbg.pid).withPauseThis(async thread => {{
            await thread.stepi();
            console.log(String((await thread.backtrace(1))[0].pc),String(old));
        }});
    """)
    assert int(logs(moved)[0][0]) != int(raw["threads"][0]["frames"][0]["pc"], 0), moved
    resolved = client.web_snapshot(snapshot_id=snapshot_id)["result"]
    assert_resolved_capture(raw, resolved)
    frames = resolved["threads"][0]["frames"]
    assert any(f.get("symbol") == "fixture_stop" for f in frames), resolved
    recovered = next(f for f in frames if f.get("symbol") == "memory_fixture")
    assert recovered["locals"]["page"]["value"] == page["value"], (page, recovered)
    original = int(logs(moved)[0][1])
    restore = client.script(f"console.log(String(dbg.memory.readUint64({address}n))); "
                            f"dbg.memory.writeUint64({address}n,{original}n);")
    assert logs(restore) == [[str(original + 1)]], restore

    script = client.tool("script_run", result_wait_ms=10000, src='''
        let timerRan = false;
        setTimeout(() => {timerRan = true;},0);
        const tasks = [dbg.snapshot(), dbg.snapshot()];
        let complete = false;
        tasks[0].then(() => { complete = true; });
        await Promise.resolve();
        if (complete) throw Error("symbol worker did not yield");
        const [capture,other] = await Promise.all(tasks);
        if (!timerRan) throw Error("JS timer starved during symbol lookup");
        if (other.snapshotId === capture.snapshotId) throw Error("overlapping captures shared an ID");
        if (!capture.snapshotId) throw Error("snapshotId missing");
        const after = await dbg.snapshotSymbols(other.snapshotId);
        const module = after.threads[0].frames[0].module;
        console.log(capture.symbolStatus, after.symbolStatus, other.timestamp === after.timestamp,
                    capture.threads[0].frames[0].pc === after.threads[0].frames[0].pc,
                    (await dbg.snapshot({dangerResolveSymbolsWhilePaused:true})).symbolStatus === "synchronized",
                    typeof module?.base === "bigint" && typeof module?.size === "number" &&
                    Boolean(module?.name && module.path));
    ''')
    assert logs(script) == [["resolved", "resolved", True, True, True, True]], script
    stale = client.web_snapshot(snapshot_id=snapshot_id, error=True)
    assert stale["error"] or stale["target_error"], stale
    saved = client.web_snapshot()["result"]["snapshotId"]
    # An ID captured on this target must also be rejected after switching targets.
    client.script("await dbg.kill();")
    owned.remove(pid)
    next_pid = client.tool("run", pause=True, path=fixture, arg=["memory"])["result"]["pid"]
    owned.add(next_pid)
    stale = client.web_snapshot(snapshot_id=saved, error=True)
    assert stale["error"] or stale["target_error"], stale
    client.script("await dbg.kill();")
    owned.remove(next_pid)


def validate_debugging(client, fixture, directory, object_file, owned):
    reply = client.tool("run", pause=True, path=fixture, arg=[])
    pid = reply["result"]["pid"]
    owned.add(pid)
    assert reply["paused_threads"] == [pid], reply
    snapshot = client.web_snapshot(tid=pid, danger_resolve_symbols_while_paused=True)["result"]
    assert snapshot["consistency"] == "thread" and snapshot["threads"][0]["tid"] == pid
    assert snapshot["threads"][0]["registers"] and snapshot["mappings"]
    symbols = client.script("""
        const names: string[] = [];
        for await (const sym of dbg.iterSymbols(/^fixture_(?=sum$)/)) names.push(sym.name);
        console.log(names);
    """)
    assert logs(symbols) == [[["fixture_sum"]]], symbols
    validate_xref(client)
    reply = client.tool("script_run", result_wait_ms=5000, src="""
        function lookup(name: string) { return m.resolve(name); }
        console.log((await lookup("Packet")) === m.fromDwarf("Packet"));
        try {
            m.fromDwarf("NoSuchType");
        } catch (error) {
            console.log(String(error).includes("NoSuchType"));
        }
    """)
    assert logs(reply) == [[True], [True]], reply
    client.script('function read(name: string) { return m.fromDwarf(name).at(1n).length; } console.log(read);',
                  invalid=True)
    client.script('m.fromDwarf("Packet").at(1n).noSuchMember', invalid=True)
    reply = client.script("""
        const Packet = m.fromDwarf("Packet");
        const packet = Packet.at((await dbg.requireSymbol("packet")).address);
        packet.length = 8;
        packet.tail[1] = 22;
        packet.flag = 6;
        console.log(packet.length.$read(), packet.tail[1].$read(), packet.flag.$read(),
                    packet.payload.word.$read(), packet.payload.octets[0].$read());
        await dbg.thread(dbg.pid).withPauseThis(async thread => {
        await dbg.prepareScratchPad();
        console.log((await thread.injectSyscall(dbg.arch === "x86_64" ? 39n : 172n))[0]);
        const address = await thread.allocate(4096);
        dbg.memory.writeUint32(address, 0x11223344, "be");
        console.log(dbg.memory.readUint32(address, "le"), dbg.memory.search(
            fmt.bytesFromHex("11 22 33 44"), address, address + 4096n)[0] === address);
        await thread.free(address, 4096);
        });
    """, result_wait_ms=5000)
    assert logs(reply) == [[8, 22, 6, 0x12345678, 0x78], [str(pid)], [0x44332211, True]], reply
    # Proxy assignment is a real write. A later bad operation must reject the
    # whole script before the first write. Read back through a separate module.
    view = """
        const name = "Packet";
        const packet = m.fromDwarf(name).at((await dbg.requireSymbol("packet")).address);
    """
    for bad_write in ("packet.length += 1", "packet.tail[1]++", "packet.length = 8n", "packet.flag = 'x'"):
        rejected = client.script(view + "packet.length = 11; " + bad_write, invalid=True)
        assert any(d["code"] == "VALUE_ASSIGNMENT" for d in rejected["result"]["diagnostics"]), rejected
    assert logs(client.script(view + """
        console.log(packet.length.$read(), packet.tail[1].$read(), packet.flag.$read());
        const saved = packet.tail[2].$read();
        const written = (packet.length = 9);
        packet.tail[2] = packet.tail[1];
        console.log(written, packet.length.$read(), packet.tail[2].$read());
        packet.length.$write(8);
        packet.tail[2].$write(saved);
    """)) == [[8, 22, 6], [9, 9, 22]]
    # Preserve the launch stop across independent RPCs.
    hit = client.script(RUN_TO + 'await runTo("fixture_stop");')
    assert hit["paused_threads"] == [pid], hit
    reply = client.script("""
        const thread = dbg.thread(dbg.pid);
        m.cdef("int FixtureSum(int,int);"); const fn = m.FixtureSum;
        const addr = (await dbg.requireSymbol("fixture_sum")).address;
        console.log((await fn.at(addr, thread.tid)(7, 12)).$read(), (await thread.evalAllowTargetCalls("fixture_sum(30, -1)")).value);
        const packet = m.fromDwarf("Packet").at((await dbg.requireSymbol("packet")).address);
        console.log(packet.node.$deref().next.$deref().value.$read());
    """, result_wait_ms=5000)
    assert logs(reply) == [[19, 29], [29]], reply
    if object_file:
        reply = client.script(f"""
            m.cdef("int Linked(int);");
            await dbg.thread(dbg.pid).withPauseThis(async t => {{
            const addr = await t.allocate(4096);
            await dbg.linkObjAt({json.dumps(object_file)},addr);
            await t.protect(addr,4096,"rx");
            const linked = await dbg.requireSymbol("fixture_linked");
            const fn = m.Linked.at(linked.address,t.tid);
            console.log((await fn(8)).$read());
            await t.free(addr,4096);
            }});
        """, result_wait_ms=5000)
        assert logs(reply) == [[17]], reply
    reply = client.script("""
        import type { BreakpointOnce, Value } from "aidbg";
        let second: BreakpointOnce;
        const first = dbg.hardwareWatchpointOnce("watched", hit => {
            if (second.listLocationsNow().length) throw Error("sibling still installed");
            second.remove();
            throw Error("first watch failed");
        }, {length:4, access:"write"});
        second = dbg.hardwareWatchpointOnce("watched", hit => {
            if (hit.breakpoint.listLocationsNow().length) throw Error("watch still installed");
            console.log("write", hit.access, (hit.before as Value.Scalar<number>).$read(),
                        (hit.after as Value.Scalar<number>).$read());
            hit.breakpoint.remove();
        }, {length:4, access:"write"});
        dbg.onSignal("SIGUSR1", async hit => {
            console.log(hit.signalName, hit.thread.tid);
            hit.setDecisionForCallbackEnd("discardAndStayPaused");
            hit.removeThisHandler();

        });
        await fmt.gdb("continue");
        try {
            await first.waitHit(4000);
            throw Error("lost sibling failure");
        } catch (error) {
            if (String(error) !== "Error: first watch failed") throw error;
        }
        if (!await second.waitHit(4000)) throw Error("lost sibling hit");
        console.log("both watches settled");
    """, result_wait_ms=6000)
    events = logs(reply)
    output = list(reply["output"])
    if not reply["paused_threads"]:
        reply = await_state(client, lambda state: bool(state["paused_threads"]))
        events += logs(reply)
        output.extend(reply["output"])
    assert "first watch failed" in str(output),output
    assert ["write", "write", 33, 44] in events, reply
    assert ["SIGUSR1", pid] in events and ["both watches settled"] in events, reply
    assert not reply["waiting_inputs"], reply
    assert reply["paused_threads"] == [pid], reply
    dump = str(directory / ("target-" + Path(fixture).name + ".zst"))
    frame_probe = """
        const frames = await dbg.thread(dbg.pid).backtrace(2);
        for (const f of frames) console.log(f.pc, f.lookupPc, f.sp, f.unwindMethod);
    """
    live_frames = logs(client.script(frame_probe))
    assert len(live_frames) == 2 and live_frames[0][3] == "registers", live_frames
    # Instruction xref needs captured code bytes across all pages of main.
    saved = client.script(f'await dbg.coredump({json.dumps(dump)}, "full");', result_wait_ms=15000)
    assert saved["result"]["status"] == "completed" and Path(dump).is_file(), saved
    reply = client.tool("core_open", path=dump, executable=fixture)
    assert "unavailable for a core file" in str(client.tool("gdb", command="info proc cmdline"))
    core_threads = client.tool("gdb", command="info threads; bt 2; x/i $pc")
    core_scope = client.tool("gdb", command="info scope fixture_stop")
    assert any("argument argument: Packet *" in r["value"].get("text", "") for r in core_scope["output"]), core_scope
    thread_text = core_threads["output"][0]["value"]["text"]
    assert re.search(rf'^. {pid} "[^"]+"  0x[0-9a-f]+', thread_text, re.M), thread_text
    assert "NotSupport" in client.tool("gdb", command="c", error=True)["error"]
    assert not reply["paused_threads"] and reply["result"]["dwarf_available"], reply
    raw_core = client.web_snapshot()["result"]
    assert_raw_snapshot(raw_core)
    assert raw_core["threads"][0]["tid"] == pid
    rich_core = client.web_snapshot(danger_resolve_symbols_while_paused=True)["result"]
    assert rich_core["symbolStatus"] == "synchronized"
    resolved_core = client.web_snapshot(snapshot_id=raw_core["snapshotId"])["result"]
    assert_resolved_capture(raw_core, resolved_core)
    rich_symbols = {f["symbol"] for f in rich_core["threads"][0]["frames"] if f.get("symbol")}
    derived_symbols = {f["symbol"] for f in resolved_core["threads"][0]["frames"] if f.get("symbol")}
    assert rich_symbols & derived_symbols, (rich_core["threads"], resolved_core["threads"])
    capture = client.tool("script_run", result_wait_ms=10000, src="""
        const a = await dbg.snapshot();
        const b = await dbg.snapshot();
        const {address} = await dbg.requireSymbol("fixture_stop");
        const line = await dbg.addrToLine(address);
        console.log(a.symbolStatus, b.symbolStatus, a.threads[0].frames[0].pc === b.threads[0].frames[0].pc,
                    line?.file.endsWith("session_fixture.c"));
    """)
    assert logs(capture) == [["resolved","resolved",True,True]], capture
    core_global = client.script('console.log((await m.globalVar("packet")).length.$read());')
    assert logs(core_global) == [[8]], core_global
    core_frames = logs(client.script(frame_probe))
    assert [f[:3] for f in core_frames] == [f[:3] for f in live_frames], (core_frames, live_frames)
    assert core_frames[0][3] == "registers" and core_frames[1][3], core_frames
    # The same explicitly loaded rule file can be replayed on another verified ELF instance.
    rule_file = directory / "global-context-rule.ts"
    location = logs(client.script("""
        const symbol = await dbg.requireSymbol("global_context");
        const loc = m.storageLocation(symbol.address);
        if (!m.storageAt(symbol.address)?.$format().includes("42")) throw Error("core global storage");
        console.log(loc.buildId, String(loc.offset));
    """, result_wait_ms=5000))[0]
    rule_file.write_text(f'm.annotate({{buildId:{json.dumps(location[0])},offset:{int(location[1])}n}},m.u32());')
    load = client.tool("script_run",server=str(rule_file),result_wait_ms=5000)
    assert load["result"]["status"] == "completed", load
    assert logs(client.script('console.log(m.storageAt((await dbg.requireSymbol("global_context")).address)?.$format());', result_wait_ms=5000)) == [["42"]]
    validate_xref(client)
    reply = client.script("""
        const packet = m.fromDwarf("Packet").at((await dbg.requireSymbol("packet")).address);
        console.log(m.u64().at((await dbg.requireSymbol("fixture_wide")).address).$read());
        console.log(packet.length.$read(), packet.flag.$read(),
                    packet.node.$deref().next.$deref().value.$read());
        console.log(dbg.disassemble("fixture_sum", 3).every(instruction => instruction.bytes.length > 0));
        const symbol = await dbg.requireSymbol("fixture_sum");
        const instructions = dbg.disassemble("fixture_sum");
        const last = instructions[instructions.length - 1];
        console.log(instructions[0].address === symbol.address &&
                    last.address + BigInt(last.bytes.length) === symbol.address + BigInt(symbol.size!));
        try { await dbg.withPauseAll(() => 0); } catch(error) { console.log((error as Error).name); }
    """, result_wait_ms=5000)
    assert logs(reply) == [["18446744073709551615"], [8, 6, 29], [True], [True], ["NotSupport"]], reply
    os.kill(pid, signal.SIGKILL)
    owned.remove(pid)


def validate_saturated_exit(client, fixture, owned):
    pid = client.tool("run", pause=True, path=fixture, arg=["event-history"])["result"]["pid"]
    owned.add(pid)
    client.tool("gdb", command="continue")
    # No wait consumes thread exits while the history fills.
    result = client.script("""
        const exit = await dbg.waitExit(180000);
        console.log(exit.kind, exit.kind === "exit" && exit.reason === "code" && exit.code);
    """, result_wait_ms=100)
    script_id = result["result"]["script_id"]
    deadline = time.monotonic() + 190
    while not logs(result) and time.monotonic() < deadline:
        result = client.tool("script_wait", script_id=script_id, result_wait_ms=2000)
    assert logs(result) == [["exit", 23]], result
    assert result["dropped_events"] > 0 and result["pending_events"] <= 4096, result
    assert client.tool("status")["pending_events"] == result["pending_events"]
    owned.remove(pid)


def validate_event_queue(client, fixture, owned):
    result = client.tool("run", pause=True, path=fixture, arg=["events"])
    pid = result["result"]["pid"]
    owned.add(pid)
    assert result["result"]["scratchpad"] and not result["signals"], result
    numeric = client.script("""
        const seen = new Set<bigint>();
        const points: import("aidbg").Breakpoint[] = [];
        const observed = new Set<bigint>();
        for (const name of ["42", "0x2a"]) {
            const symbol = await dbg.findSymbol(name);
            if (!symbol || symbol.address === 42n || seen.has(symbol.address)) throw Error("missing distinct ELF symbol " + name);
            const addr = symbol.address;
            seen.add(addr);
            if (dbg.disassemble(name)[0].address !== addr || dbg.disassemble(name,1)[0].address !== addr)
                throw Error("disassembly used a numeric address for " + name);
            for (const at of [name, addr]) {
                await fmt.address(at);
                fmt.memory(at,1);
                fmt.disassemble(at,1);
            }
            const point = dbg.softwareBreakpoint(name, () => { observed.add(addr); });
            if (point.address !== addr) throw Error("wrong breakpoint address for " + name);
            points.push(point);
        }
        const tids: number[] = [];
        const done = createCompletion();
        const workers = dbg.softwareBreakpoint("fixture_stop", hit => {
            tids.push(hit.thread.tid);
            if (tids.length === 2) done.complete();
        });
        await fmt.gdb("continue");
        if (!await done.wait(3000) || new Set(tids).size !== 2) throw Error("worker hits");
        if (observed.size !== 2) throw Error("numeric symbol was missed");
        for (const point of points) point.remove();
        workers.remove();
        console.log("hit both numeric symbols");
    """, result_wait_ms=10000)
    assert logs(numeric)[-1:] == [["hit both numeric symbols"]], numeric
    rendered = [row["value"]["text"] for row in numeric["output"] if row["value"]["kind"] == "fmt"]
    assert len(rendered) == 12 and rendered[:3] == rendered[3:6] and rendered[6:9] == rendered[9:], numeric
    print("Verified numeric ELF names in breakpoint hits, disassembly and fmt", flush=True)
    reply = client.script("""
        const addr = (await dbg.requireSymbol("fixture_stop")).address;
        const line = (await dbg.addrToLine(addr))!;
        const roundtrip = dbg.lineToAddr(line.file,line.line);
        if (typeof roundtrip !== "bigint") throw Error("missing source address");
        if (dbg.lineToAddr("__aidbg_missing_source__.c",1) !== null) throw Error("missing line must return null");
        for (const invalid of [0,-1,1.5,2**53,NaN,Infinity]) {
            let rejected = false;
            try { dbg.lineToAddr(line.file,invalid); } catch { rejected = true; }
            if (!rejected) throw Error("accepted invalid line");
        }
        console.log((await dbg.addrToLine(roundtrip))?.line === line.line);
    """, result_wait_ms=5000)
    assert logs(reply) == [[True]] and not reply["waiting_events"], reply
    chunks = [numeric, reply]
    deadline = time.monotonic() + 5
    while not any("enter data" in row["process_output"]["stdout"] for row in chunks):
        assert time.monotonic() < deadline, chunks
        chunks.append(client.tool("shell", command=":"))
        time.sleep(.02)
    assert any("stderr ready" in row["process_output"]["stderr"] for row in chunks), chunks
    assert not any(row["signals"] for row in chunks) and not chunks[-1]["paused_threads"], chunks
    output = client.script(r"""
        console.log(dbg.process.stdout.read().text, dbg.process.stderr.read().text);
        console.log(dbg.process.stdin.write("answer\n"));
        dbg.process.stdin.close();
        const exit = await dbg.waitExit();
        if (exit.kind !== "exit" || exit.reason !== "code") throw new Error(exit.kind);
        console.log(exit.code);
        console.log((await dbg.waitExit(1)).kind);
    """)
    if not any(row == ["ended"] for row in logs(output)):
        tail = await_state(client, lambda row: not row["waiting_events"] and not row["running_scripts"])
        output["output"] += tail["output"]
    assert logs(output) == [["enter data\n","stderr ready\n"],[7],[37],["ended"]], output
    owned.remove(pid)

    result = client.tool("run", pause=True, path="/bin/sh", arg=["-c", "exit 29"])
    pid = result["result"]["pid"]
    owned.add(pid)
    result = client.script("""
        await fmt.gdb("continue");
        const stop = await dbg.waitExit();
        if (stop.kind !== "exit" || stop.reason !== "code" || stop.scope !== "process") throw new Error(stop.kind);
        console.log(stop.code);
    """)
    if not logs(result):
        tail = await_state(client, lambda row: not row["waiting_events"] and not row["running_scripts"])
        result["output"] += tail["output"]
    assert logs(result) == [[29]], result
    owned.remove(pid)


def validate_bound_gdb(client, fixture, owned):
    pid = client.tool("run", path=fixture, arg=["steps"], pause=True)["result"]["pid"]
    owned.add(pid)
    # Verify the same commands through the public MCP and TS paths.
    denied = client.tool("gdb", command=f"thread {pid}; ni; p/x $pc", error=True)
    assert not denied["output"] and "nexti()" in denied["error"], denied
    reply = client.script(stop_on_call("step_driver") + r"""
        const run = fmt.gdb;
        const vars = {saved:0};
        async function helper() {
            await Promise.resolve();
            const text = await run("set $saved=17; si; p/x $pc; finish; p/x $pc", vars);
            const pc = text.split("\n").map(s => BigInt(s));
            if (pc.length !== 2 || pc[0] === before.pc || pc[1] !== dest || vars.saved !== 17)
                throw Error("bad GDB continuation: " + text);
        }
        async function reject(cmd: string) {
            try { await run(cmd); } catch { return; }
            throw Error("accepted " + cmd);
        }
        await reject("si");
        await dbg.withPauseSome([t.tid], () => reject("ni"));
        await dbg.withPauseAll(() => reject("finish"));
        let wake: any;
        const later = new Promise<void>(resolve => {wake=resolve});
        let stale: any;
        await t.withPauseThis(async thread => {
            stale = later.then(async () => {
                await reject("p/x $pc");
                await reject("si");
                return true;
            });
            await reject("si; thread 2147483647");
            await reject("ni; if 0; interrupt; end");
            await reject("si; ni 0");
            await reject("si; continue");
            await reject("ni; thread apply all bt");
            await reject("si; frame 1; finish");
            await reject("si; frame 1; if 0; frame 0; end; finish");
            if ((await frame()).pc !== before.pc) throw Error("partial step before preflight");
            await helper();
            await checkReturn();
        });
        await t.withPauseThis(async () => {
            wake();
            if (!(await stale)) throw Error("stale callback");
            await checkReturn();
        });
        const nop = dbg.disassemble("step_line").find(i => i.mnemonic === "nop")!;
        await runTo(nop.address);
        await t.withPauseThis(async () => {
            await run("si 3; nexti 2");
            if ((await frame()).pc !== nop.address + 5n * BigInt(nop.bytes.length)) throw Error("step count");
        });
        console.log("completed");
    """, result_wait_ms=5000)
    assert logs(reply) == [["completed"]] and reply["paused_threads"] == [pid], reply
    client.script("await dbg.kill();")
    owned.remove(pid)


def validate_selected_gdb(client, fixture, owned):
    for scope in ("dbg.withPauseAll(", "dbg.withPauseSome([main, peer],"):
        pid = client.tool("run", path=fixture, arg=["step-threads"], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(stop_on_call("step_driver") + """
            const main = dbg.pid;
            const peer = dbg.threads().find(t => t.tid !== main)!.tid;
            const original = dbg.selection().tid;
            let stale: any;
            async function deny(fn: () => unknown) {
                try { await fn(); } catch { return; }
                throw Error("accepted invalid step");
            }
            await dbg.thread(main).withPauseThis(async t => {
                await deny(() => fmt.gdb("frame 1; si"));
                await fmt.gdb("frame 1");
                await Promise.resolve();
                if (dbg.selection().index !== 1 || !(await t.fmt.gdb("frame")).includes("Frame #1"))
                    throw Error("frame selection lost across await");
                await deny(() => fmt.gdb("si"));
                await deny(() => t.fmt.gdb("ni"));
                await deny(() => t.stepi());
                if ((await frame()).pc !== before.pc) throw Error("advanced from a nonzero frame");
                await t.fmt.gdb("frame 0");
            });
            await dbg.withPauseSome([main], async threads => {
                await deny(() => fmt.gdb("ni"));
                await deny(() => fmt.gdb("thread " + main + "; si; thread " + peer));
                await deny(() => threads[0].fmt.gdb("thread " + peer + "; ni"));
                if ((await frame()).pc !== before.pc) throw Error("partially executed an invalid batch");
                stale = threads[0].fmt.gdb;
            });
            await """ + scope + """async threads => {
                await deny(() => stale("si"));
                await deny(() => fmt.gdb("ni"));
                const worker = threads.find(t => t.tid === peer)!;
                const idle = (await worker.backtrace(1))[0].pc;
                const driver = threads.find(t => t.tid === main)!;
                await fmt.gdb("thread " + peer);
                await Promise.resolve();
                if (dbg.selection().tid !== peer || BigInt(await fmt.gdb("p/x $pc")) !== idle)
                    throw Error("lost explicit selection");
                await driver.fmt.gdb("si");
                if (dbg.selection().tid !== peer || (await frame()).pc === before.pc)
                    throw Error("pinned call changed selection");
                await fmt.gdb("thread " + main + "; finish; thread " + peer);
                await checkReturn();
                if ((await worker.backtrace(1))[0].pc !== idle || dbg.selection().tid !== peer)
                    throw Error("stepped a peer");
                await fmt.gdb("thread " + main);
                await Promise.resolve();
                const pc = await fmt.gdb("si; p/x $pc");
                if (BigInt(pc) === dest || (await frame()).pc !== BigInt(pc)) throw Error("wrong continuation");
                await fmt.gdb("thread " + peer);
            });
            if (dbg.selection().tid !== original) throw Error("leaked selection");
            await deny(() => stale("ni"));
            console.log("completed");
        """, result_wait_ms=5000)
        assert logs(reply) == [["completed"]] and reply["paused_threads"] == [pid], reply
        client.script("await dbg.kill();")
        owned.remove(pid)


    # Pinned batches on distinct threads have independent continuations.
    pid = client.tool("run", path=fixture, arg=["step-schedule"], pause=True)["result"]["pid"]
    owned.add(pid)
    reply = client.script(stop_on_call("step_schedule") + """
        await dbg.withPauseAll(async threads => {
            const text = await Promise.all(threads.map(t => t.fmt.gdb("si; p/x $pc")));
            console.log(threads.length, (await Promise.all(threads.map(async (t,i) => BigInt(text[i]) === (await t.backtrace(1))[0].pc))).every(Boolean));
        });
    """, result_wait_ms=4000)
    assert logs(reply) == [[2, True]], reply
    client.script("await dbg.kill();")
    owned.remove(pid)


def validate_syscall_steps(client, fixture, owned):
    if os.uname().machine == "x86_64":
        pid = client.tool("run", path=fixture, arg=["step-raw-syscall"], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(RUN_TO + """
            await runTo("step_getpid_instruction");
            await dbg.thread(dbg.pid).withPauseThis(async t => {
                const before = await t.readRegisters() as any;
                await t.stepi();
                const after = await t.readRegisters() as any;
                if (after.rip !== before.rip + 2n || Number(after.rax) !== dbg.pid)
                    throw Error("getpid step lost or repeated");
            });
            const exit = dbg.waitExit(2000);
            await fmt.gdb("continue");
            const result = await exit;
            console.log(result.kind === "exit" && result.reason === "code" && result.code);
        """, result_wait_ms=4000)
        assert logs(reply) == [[0]] and not reply["signals"] and not reply["paused_threads"], reply
        owned.remove(pid)

    for phase, command in (("both", "si"), ("both", "ni"), ("entry", "ni"), ("exit", "si"),
                           ("both", "typescript"), ("both", "finish")):
        pid = client.tool("run", path=fixture, arg=["step-syscall"], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(RUN_TO + """
            await runTo("step_syscall");
            const command = """ + json.dumps(command) + """;
            const events: string[] = [];
            dbg.catchSyscall(dbg.pid, """ + json.dumps(phase) + """, async hit => {
                if (hit.name !== "getpid") return;
                events.push(hit.phase);
                if (events.length > 2) throw Error("duplicate syscall stop");
                await Promise.resolve();
                const pc = async () => (await hit.thread.backtrace(1))[0].pc;
                const before = await pc();
                if (hit.phase === "exit" && Number(hit.result) !== dbg.pid) throw Error("invalid result");
                if (command === "typescript") await hit.thread.stepi();
                else if (command === "finish" && hit.phase === "entry") {
                    try { await fmt.gdb("finish"); throw Error("skipped exit catch"); }
                    catch (e) { if (!String(e).includes("syscall catch")) throw e; }
                } else await fmt.gdb(command);
                if (hit.phase === "entry") {
                    const regs = await hit.thread.readRegisters() as any;
                    if (Number(dbg.arch === "aarch64" ? regs.x0 : regs.rax) !== dbg.pid)
                        throw Error("entry did not reach syscall exit");
                } else if (before === await pc()) throw Error("exit did not advance");
                console.log(hit.phase);
            });
            const exit = dbg.waitExit(2500);
            await fmt.gdb("continue");
            console.log((await exit).kind, events.join(","));
        """, result_wait_ms=4000)
        phases = ["entry", "exit"] if phase == "both" else [phase]
        assert logs(reply) == [[p] for p in phases] + [["exit", ",".join(phases)]], (phase, command, reply)
        assert not reply["paused_threads"], reply
        owned.remove(pid)


    # A blocking read must not strand the thread when the pause budget runs out.
    pid = client.tool("run", path=fixture, arg=["attach-progress"], pause=True)["result"]["pid"]
    owned.add(pid)
    reply = client.script(RUN_TO + """
        await runTo("progress_fixture");
        let started = false;
        dbg.catchSyscall(dbg.pid, "entry", async hit => {
            if (hit.name !== "read" || started) return;
            started = true;
            await fmt.gdb("si");
            console.log("unexpected completion");
        });
        await fmt.gdb("continue");
        await sleep(1050);
        dbg.process.stdin.write("z");
        let output = "";
        while (!output.includes("z")) {
            const chunk = await dbg.process.waitOutput({timeoutMs:1500});
            if (chunk.timedOut || chunk.eof) break;
            output += chunk.stdout;
        }
        console.log(started, output.includes("z"));
    """, result_wait_ms=4500)
    assert logs(reply) == [[True, True]] and "PAUSE_TIMEOUT" in str(reply) and not reply["paused_threads"], reply
    client.script("await dbg.kill();")
    owned.remove(pid)


def validate_next_call(client, fixture, owned):
    checks = {
        "await thread.nexti();": "pc + BigInt(call.bytes.length)",
        '''const first = fmt.gdb("ni");
            let busy = false;
            try { await fmt.gdb("si"); } catch (e) { busy = String(e).includes("pending GDB step"); }
            await first;
            if (!busy) throw Error("concurrent stepping");''': "pc + BigInt(call.bytes.length)",
        'await fmt.gdb("stepi 1");': "callee.address",
        "await thread.stepi();": "callee.address",
        "await thread.runToAndEnterCall(1);": "callee.address",
    }
    for action, expected in checks.items():
        launched = client.tool("run", pause=True, path=fixture, arg=["child"])
        pid = launched["result"]["pid"]
        owned.add(pid)
        result = client.tool("script_run", result_wait_ms=5000, src=RUN_TO + f"""
            await runTo("child_fixture");
            await dbg.thread(dbg.pid).withPauseThis(async thread => {{
            await thread.runToBranch();
            const pc = (await thread.backtrace(1))[0].pc;
            await thread.runToCall();
            if ((await thread.backtrace(1))[0].pc !== pc) throw new Error("passed the call");
            const [call] = dbg.disassemble(pc, 1);
            const callee = await dbg.requireSymbol("fixture_stop");
            if (!["bl", "call"].includes(call.mnemonic)) throw new Error(call.mnemonic);
            {action}
            console.log((await thread.backtrace(1))[0].pc === {expected});
            }});
        """)
        assert logs(result) == [[True]], (action, result)
        client.script("await dbg.kill();")
        owned.remove(pid)


def stop_on_call(name):
    return RUN_TO + f"""
        await runTo("{name}");
        const t = dbg.thread(dbg.pid);
        await t.withPauseThis(thread => thread.runToCall());
        const frame = async () => (await t.backtrace(1))[0];
        const before = (await frame());
        const call = dbg.disassemble(before.pc, 1)[0];
        if (!["bl", "call"].includes(call.mnemonic)) throw Error(call.mnemonic);
        const dest = before.pc + BigInt(call.bytes.length);
        async function checkReturn() {{
            const after = (await frame());
            if (after.pc !== dest || after.sp !== before.sp) throw Error("wrong return frame");
        }}
    """


STEP_TIMING = stop_on_call("step_driver") + """
    const next = await dbg.measure(() => t.withPauseThis(thread => thread.nexti()));
    await checkReturn();
    const nop = dbg.disassemble("step_line").find(i => i.mnemonic === "nop")!;
    await runTo(nop.address);
    const line = await dbg.measure(() => t.withPauseThis(thread => thread.stepi(16)));
    if ((await frame()).pc !== nop.address + 16n * BigInt(nop.bytes.length)) throw Error("wrong source line");
    console.log(next.elapsedMs, line.elapsedMs);
"""

STEP_CATCH_TIMING = stop_on_call("step_driver") + """
    dbg.catchSyscall(dbg.pid, "both");
    const next = await dbg.measure(() => t.withPauseThis(thread => thread.nexti()));
    await checkReturn();
    dbg.catchSyscall(dbg.pid, null);
    console.log(next.elapsedMs);
"""

# Discover the execution bank size on this CPU. Use addresses outside the call.
FULL_BANK = """
    const base = (await dbg.requireSymbol("fixture_dense_disassembly")).address;
    const slots = [];
    for (let i = 0; i <= 32; ++i) {
        try { slots.push(dbg.hardwareBreakpoint(base + 4n * BigInt(i))); }
        catch (e) { if (!String(e).includes("slots exhausted")) throw e; break; }
    }
    if (!slots.length || slots.length > 32) throw Error("failed to fill hardware bank");
    const original = dbg.memory.readUint32(dest);
    const checkCode = () => {
        if (dbg.memory.readUint32(dest) !== original) throw Error("leaked return trap");
    };
"""

STEP_FULL_TIMING = stop_on_call("step_driver") + FULL_BANK + """
    const next = await dbg.measure(() => t.withPauseThis(thread => thread.nexti()));
    await checkReturn(); checkCode();
    console.log(next.elapsedMs);
"""


def validate_tail_frames(client, directory, owned):
    # Keep the machine code and .eh_frame identical in both runs. Disable
    # build-id lookup so a separate debug file cannot undo the control.
    source = Path(__file__).with_name("tail_calls.c")
    full, stripped = directory / "tail-dwarf", directory / "tail-no-dwarf"
    env = dict(os.environ, LC_ALL="C", DEBUGINFOD_URLS="")

    def run(*args):
        return subprocess.check_output(args, env=env, text=True, timeout=30)

    run("gcc", "-O2", "-gdwarf-5", "-foptimize-sibling-calls", "-Wl,--build-id=none",
        source, "-o", full)
    run("objcopy", "--strip-debug", full, stripped)
    branch = run("objdump", "-d", "--disassemble=tail_b", full)
    assert re.search(r"\b(?:jmp|b)\s+\w+\s+<tail_c>", branch), branch
    dwarf = run("readelf", "--debug-dump=info", full)
    assert "DW_TAG_call_site" in dwarf and "DW_AT_call_origin" in dwarf, dwarf
    assert re.search(r"DW_AT_call_tail_call\s*:\s*1\b", dwarf), dwarf
    assert ".debug_info" not in run("readelf", "-SW", stripped)

    physical = ["tail_c", "tail_a", "main"]
    logical = ["tail_c", "tail_b", "tail_a", "main"]
    for binary in (full, stripped):
        pid = client.tool("run", path=str(binary), pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(RUN_TO + """
            await runTo("tail_c");
            console.log((await dbg.thread(dbg.pid).backtrace(4)).map(f => f.symbol ?? "?"));
        """, result_wait_ms=8000)
        assert reply["result"]["status"] == "completed", reply
        [[frames]] = logs(reply)
        assert frames[:3] == physical or (binary == full and frames == logical), frames
        print(binary.name, "aidbg", frames[:frames.index("main") + 1])
        client.script("await dbg.kill();")
        owned.remove(pid)
        if shutil.which("gdb"):
            bt = run("gdb", "-q", "-nx", "-batch", "-ex", "set disable-randomization off",
                     "-ex", "break *tail_c", "-ex", "run", "-ex", "bt 4",
                     "-ex", "info frame 1", "--args", binary)
            frames = re.findall(r"^#\d+\s+.*?\b(tail_[abc]|main)\s*\(", bt, re.M)
            assert frames == (logical if binary == full else physical), bt
            assert ("tail call frame" in bt) == (binary == full), bt
            print(binary.name, "GDB", frames)
        else:
            print(binary.name, "GDB comparison skipped (GDB unavailable)")


def validate_parallel_steps(client, fixture, owned):
    cases = list(product(("finish", "nexti", "runToAddress"), (False, True), ("step-parallel", "step-staggered")))
    # A call longer than the pause budget is fine while all threads run.
    cases.append(("finish", True, "step-long"))
    cases.append(("finish", True, "step-exit"))
    cases.extend(product(("gdb-finish", "gdb-nexti", "gdb-until", "gdb-next"), (False, True), ("step-parallel",)))
    cases.append(("gdb-finish", True, "step-exit"))
    for mode, full, arg in cases:
        via_gdb = mode.startswith("gdb-")
        mode = mode.removeprefix("gdb-")
        action = 'await stepAndRead(t.tid);' if via_gdb else 'await t.' + mode + ("(dest);" if mode == "runToAddress" else "();")
        pid = client.tool("run", path=fixture, arg=[arg], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script("""
            const call = dbg.disassemble("parallel_call").find(i => ["call", "blr"].includes(i.mnemonic))!;
            const dest = call.address + BigInt(call.bytes.length);
            const beat = (await dbg.requireSymbol("parallel_beat")).address;
            const patched = (await dbg.requireSymbol("parallel_patched")).address;
        """ + (FULL_BANK if full else "") + """
            const run = fmt.gdb;
            async function stepAndRead(tid: number) {
                await Promise.resolve();
                if (dbg.selection().tid !== tid) throw Error("wrong callback before GDB step");
                const pc = await run(""" + ('("until *" + dest + "; p/x $pc")' if mode == "until" else json.dumps(mode + "; p/x $pc")) + """);
                if (dbg.selection().tid !== tid || BigInt(pc) !== dest) throw Error("wrong callback after GDB step");
            }
            const results: number[] = [];
            const expectExit = """ + str(arg == "step-exit").lower() + """;
            const finished = createCompletion();
            const threads = new Set<number>();
            let active = 0, peak = 0;
            const bp = dbg.softwareBreakpoint(""" + ('"parallel_body"' if mode == "finish" else 'call.address') + """, async hit => {
                const t = hit.thread;
                const r = await t.readRegisters() as any;
                const arg = Number(dbg.arch === "aarch64" ? r.x0 : r.rdi);
                if (arg === 4) return;
                const before = dbg.memory.readUint32(beat);
                threads.add(t.tid);
                peak = Math.max(peak, ++active);
                try {
                    """ + action + """
                    const returned = await t.readRegisters() as any;
                    const ret = Number(dbg.arch === "aarch64" ? returned.x0 : returned.rax);
                    if (ret !== 100 + arg || (await t.backtrace(1))[0].pc !== dest)
                        throw Error("wrong thread or return PC");
                    if (dbg.memory.readUint32(beat) <= before) throw Error("heartbeat blocked");
                    results.push(ret);
                } catch (e) {
                    if (!expectExit || arg !== 0 || !String(e).includes("thread exit")) throw e;
                    results.push(-1);
                } finally { --active; }
                if (results.length === 4) finished.complete();
            });
            await fmt.gdb("continue");
            try {
                if (!await finished.wait(5000)) throw Error("parallel steps did not finish");
                await sleep(1);
                console.log(threads.size, peak, results.sort(), dbg.memory.readUint32(patched));
            """ + ("checkCode();" if full else "") + """
            } finally { bp.remove(); }
        """, result_wait_ms=6500)
        expected = [-1 if arg == "step-exit" else 100, 101, 102, 103]
        assert logs(reply) == [[4, 4, expected, int(full)]], (mode, full, arg, reply)
        assert not reply["paused_threads"], reply
        assert logs(client.script("const exit = await dbg.waitExit(3000); console.log(exit.kind === 'exit' && exit.reason === 'code' && exit.code);")) == [[0]]
        owned.remove(pid)


def validate_stepping(client, fixture, owned):
    def check(arg, src):
        pid = client.tool("run", path=fixture, arg=[arg], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(src, result_wait_ms=8000)
        assert reply["result"]["status"] == "completed", reply
        assert len(reply["paused_threads"]) <= 1, reply
        if reply["paused_threads"]:
            client.script("await dbg.kill();")
        else:
            assert logs(client.script("console.log((await dbg.waitExit(3000)).kind);")) == [["exit"]]
        owned.remove(pid)
        return reply

    check("steps", STEP_TIMING)
    check("step-threads", STEP_TIMING)
    start = stop_on_call("step_schedule") + """
        const peer = dbg.threads().find(row => row.tid !== dbg.pid)!.tid;
        const ack = (await dbg.requireSymbol("step_ack")).address;
    """
    check("step-schedule", start + "await t.withPauseThis(thread => thread.nexti()); await checkReturn();")
    chain = """
        await checkReturn();
        const read = async (name: string) => dbg.memory.readUint64((await dbg.requireSymbol(name)).address);
        if (!dbg.memory.readUint32(ack) || await read("step_link") !== await read("step_outer_fp"))
            throw Error("peer blocked or frame chain corrupted");
        const seen = await read("step_observed_return");
        const r = await t.readRegisters();
        if ((dbg.arch === "aarch64" ? (r as {x30: bigint}).x30 : dbg.memory.readUint64(await read("step_saved_slot"))) !== dest)
            throw Error("return link not restored");
    """
    check("step-schedule", start + 'await t.withPauseThis(thread => thread.nexti(1, "scratchpad"));' + chain + """
        if (seen !== dest) throw Error("hardware must take precedence");
    """)
    for gdb in (False, True):
        run = ('await fmt.gdb("set next-fallback scratchpad"); await t.withPauseThis(thread => thread.nexti());' if gdb
               else 'await t.withPauseThis(thread => thread.nexti(1, "scratchpad"));')
        check("step-reenter", start + FULL_BANK + run + chain + """
            checkCode();
            if (seen === dest) throw Error("scratchpad was not used");
            if (await read("step_peer_return") !== dest) throw Error("changed peer return address");
        """)
    bare = stop_on_call("step_bare_call") + FULL_BANK
    check("step-bare", bare + """
        await t.withPauseThis(thread => thread.nexti(1, "scratchpad"));
        await checkReturn(); checkCode();
        const r = await t.readRegisters();
        const seen = dbg.arch === "aarch64" ? (r as {x0: bigint}).x0 : (r as {rax: bigint}).rax;
        if (seen === dest || !seen) throw Error("frameless call missed scratchpad");
    """)
    tail = stop_on_call("step_tail_call")
    for arg in ("step-tail", "step-tail-jump"):
        for method in ("hardware", "software", "scratchpad"):
            check(arg, tail + (FULL_BANK if method != "hardware" else "") + f"""
                await t.withPauseThis(thread => thread.nexti(1, "{'software' if method == 'software' else 'scratchpad'}"));
                await checkReturn();
                {"checkCode();" if method != "hardware" else ""}
                const r = await t.readRegisters();
                const link = dbg.arch === "aarch64" ? (r as {{x0: bigint}}).x0 : (r as {{rax: bigint}}).rax;
                if (!link || (link !== dest) !== {str(method == "scratchpad").lower()})
                    throw Error("wrong inherited return address");
            """)
    check("step-tail", tail + """
        await t.withPauseThis(thread => thread.stepi());
        for (const name of ["step_tail_head", "step_tail_hop"]) {
            if ((await frame()).pc !== (await dbg.requireSymbol(name)).address) throw Error("skipped " + name);
            await t.withPauseThis(thread => thread.nexti());
        }
        if ((await frame()).pc !== (await dbg.requireSymbol("step_bare")).address) throw Error("missed tail target");
        await t.withPauseThis(thread => thread.finish()); await checkReturn();
    """)
    check("step-tail-jump", tail + "await t.withPauseThis(thread => thread.stepi()); await t.withPauseThis(thread => thread.finish()); await checkReturn();")
    inner_stop = """
        const inside = dbg.disassemble("step_bare", 4).find(i => i.mnemonic === "nop")!;
        const arrived = createCompletion();
        const bp = dbg.softwareBreakpoint(inside.address, arrived.complete);
        try { await t.withPauseThis(thread => thread.nexti(1, "scratchpad")); throw Error("missed frameless stop"); }
        catch (e) { if (!String(e).includes("interrupted")) throw e; }
        if (!await arrived.wait(1000) || (await t.backtrace(3))[1]?.pc !== dest)
            throw Error("missing caller at frameless stop");
        bp.remove();
    """
    check("step-tail", tail + FULL_BANK + inner_stop + """
        slots[0].remove();
        await t.withPauseThis(thread => thread.finish()); await checkReturn(); checkCode();
    """)
    interrupted = bare + inner_stop
    check("step-bare", interrupted + """
        slots[0].remove();
        await t.withPauseThis(thread => thread.runToAddress(dest)); await checkReturn(); checkCode();
    """)
    with tempfile.TemporaryDirectory() as directory:
        marker = Path(directory) / "returned"
        pid = client.tool("run", path=fixture, arg=["step-bare", str(marker)], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.script(interrupted, result_wait_ms=8000)
        assert reply["result"]["status"] == "completed", reply
        client.tool("gdb", command="detach")
        deadline = time.monotonic() + 3
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert marker.exists(), "interrupted call did not return after detach"
        owned.remove(pid)
    check("step-fork", stop_on_call("step_fork") + FULL_BANK + """
        try { await t.withPauseThis(thread => thread.nexti(1, "scratchpad")); throw Error("missing fork"); }
        catch (e) { if (!String(e).includes("interrupted")) throw e; }
        const arrived = createCompletion();
        dbg.softwareBreakpoint("step_line", arrived.complete);
        await fmt.gdb("continue");
        if (!await arrived.wait(3000)) throw Error("fork child failed to return");
    """)
    check("step-schedule", start + FULL_BANK + """
        let observed = 0;
        const bp = dbg.softwareBreakpoint("step_reply", hit => {
            if (dbg.memory.readUint32(ack)) throw Error("late peer callback");
            observed = hit.thread.tid;
        });
        await t.withPauseThis(thread => thread.nexti(1, "scratchpad"));
        if (observed !== peer || !dbg.memory.readUint32(ack)) throw Error("peer failed to progress");
        bp.remove();
        await checkReturn();
    """)
    check("step-reenter", start + FULL_BANK + """
        await t.withPauseThis(thread => thread.nexti());
        await checkReturn(); checkCode();
        if (!dbg.memory.readUint32(ack)) throw Error("bystander could not cross return point");
    """)
    check("step-recursion", stop_on_call("step_recursive") + FULL_BANK + """
        await t.withPauseThis(thread => thread.nexti(1, "scratchpad")); await checkReturn(); checkCode();
    """)
    check("step-schedule", start + FULL_BANK + """
        const arrived = createCompletion();
        dbg.softwareBreakpoint("step_walk_chain", arrived.complete);
        try { await t.withPauseThis(thread => thread.nexti(1, "scratchpad")); throw Error("missed inner stop"); }
        catch (e) { if (!String(e).includes("interrupted")) throw e; }
        if (!await arrived.wait(1000) || !(await t.backtrace(6)).some(f => f.pc === dest))
            throw Error("missing true caller at inner stop");
        const raw = await dbg.snapshot({frameLimit:6});
        if (!raw.threads.find(row => row.tid === dbg.pid)!.frames.some(f => f.pc === dest))
            throw Error("missing true caller in frame-pointer snapshot");
        slots[0].remove();
        await t.withPauseThis(thread => thread.runToAddress(dest));
        checkCode(); await checkReturn();
    """)
    check("step-schedule", start + """
        await t.withPauseThis(async thread => { await thread.stepi(); await thread.finish(); });
        await checkReturn();
    """)
    check("step-spawn", stop_on_call("step_spawn") + "await t.withPauseThis(thread => thread.nexti()); await checkReturn();")
    check("step-threads", stop_on_call("step_driver") + """
        await dbg.withPauseAll(async ts => {
            if (ts.length !== 2) throw Error("missing peer");
            await ts.find(thread => thread.tid === dbg.pid)!.nexti();
            await checkReturn();
        });
    """)
    for mode in ("replay", "off"):
        check("step-schedule", start + f'await fmt.gdb("set scheduler-locking {mode}");' + """
            await t.withPauseThis(thread => thread.nexti());
            await checkReturn();
            if (!dbg.memory.readUint32(ack)) throw Error("peer remained paused");
        """)
    check("step-schedule", start + """
        let observed = 0;
        const bp = dbg.hardwareBreakpoint("step_reply", hit => {
            if (dbg.memory.readUint32(ack)) throw Error("late peer callback");
            observed = hit.thread.tid;
        });
        await t.withPauseThis(thread => thread.nexti());
        if (observed !== peer || !dbg.memory.readUint32(ack)) throw Error("peer failed to progress");
        bp.remove();
        await checkReturn();
    """)
    # Only an explicit all-thread scope holds the peer that must answer.
    check("step-schedule", start + """
        try {
            await dbg.withPauseAll(async ts => { await ts.find(x => x.tid === dbg.pid)!.nexti(); });
            throw Error("peer ran despite withPauseAll");
        } catch (e) { if (!/deadline|PAUSE_TIMEOUT/.test(String(e))) throw e; }
        await t.withPauseThis(thread => thread.runToAddress(dest));
        await checkReturn();
        if (!dbg.memory.readUint32(ack)) throw Error("peer failed to resume after timeout");
    """)
    check("step-recursion", stop_on_call("step_recursive") + "await t.withPauseThis(thread => thread.nexti()); await checkReturn();")
    check("steps", STEP_CATCH_TIMING)
    check("step-threads", STEP_FULL_TIMING)
    check("step-identity", stop_on_call("step_identity") + FULL_BANK + """
        await t.withPauseThis(thread => thread.nexti()); await checkReturn(); checkCode();
        const seen = dbg.memory.readUint64((await dbg.requireSymbol("step_caller")).address);
        if (seen !== dest) throw Error("changed callee's return address");
    """)
    check("step-recursion", stop_on_call("step_recursive") + FULL_BANK + """
        dbg.catchSyscall(dbg.pid, "both");
        await t.withPauseThis(thread => thread.nexti()); await checkReturn(); checkCode();
        dbg.catchSyscall(dbg.pid, null);
    """)
    check("step-syscall", stop_on_call("step_syscall") + FULL_BANK + """
        const catches: import("aidbg").SyscallCaught[] = [];
        dbg.catchSyscall(dbg.pid, "exit", hit => { catches.push(hit); });
        try { await t.withPauseThis(thread => thread.nexti()); throw Error("missed catch"); }
        catch (e) { if (!String(e).includes("syscall catch")) throw e; }
        await sleep(10); const hit = catches[0];
        if (hit.kind !== "syscall" || hit.name !== "getpid" || hit.phase !== "exit") throw Error("wrong stop");
        checkCode();
        slots[0].remove();
        await t.withPauseThis(thread => thread.runToAddress(dest)); await checkReturn();
        dbg.catchSyscall(dbg.pid, null);
    """)
    check("steps", stop_on_call("step_driver") + """
        const user = dbg.hardwareBreakpoint(dest);
        dbg.catchSyscall(dbg.pid, "both");
        try { await t.withPauseThis(thread => thread.nexti()); throw Error("unexpected success"); }
        catch (e) { if (!String(e).includes("cannot preserve syscall capture")) throw e; }
        if ((await frame()).pc !== before.pc) throw Error("advanced despite conflicting slot");
        user.remove();
        await t.withPauseThis(thread => thread.nexti()); await checkReturn();
        dbg.catchSyscall(dbg.pid, null);
    """)
    for scope, phase in (("dbg.pid", "both"), ('"all"', "exit"), ("dbg.pid", "entry")):
        phases = ["entry", "exit"] if phase == "both" else [phase]
        check("step-syscall", stop_on_call("step_syscall") + f"""
            const catches: import("aidbg").SyscallCaught[] = [];
            dbg.catchSyscall({scope}, "{phase}", hit => {{ catches.push(hit); }});
            const expected = {json.dumps(phases)};
            for (let i = 0; i < expected.length; i++) {{
                try {{
                    if (i === 0) await t.withPauseThis(thread => thread.nexti());
                    else await t.withPauseThis(thread => thread.runToAddress(dest));
                    throw Error("missed catch");
                }} catch (e) {{
                    if (!String(e).includes("syscall catch")) throw e;
                }}
                await sleep(10); const hit = catches[i];
                if (hit.kind !== "syscall" || hit.phase !== expected[i] || hit.name !== "getpid")
                    throw Error("unexpected syscall stop");
                if (hit.phase === "exit" && Number(hit.result) !== dbg.pid) throw Error("wrong result");
            }}
            await t.withPauseThis(thread => thread.runToAddress(dest));
            await checkReturn();
            dbg.catchSyscall({scope}, null);
        """)
    check("steps", """
        dbg.softwareBreakpoint("fixture_disassembly");
        await new Promise<void>((resolve, reject) => {
            dbg.softwareBreakpoint("step_driver", async hit => {
                try {
                    hit.preventOtherBreakpointOnThisThread();
                    const t = hit.thread;
                    await t.runToCall();
                    const pc = (await t.backtrace(1))[0].pc;
                    const dest = pc + BigInt(dbg.disassemble(pc, 1)[0].bytes.length);
                    await t.nexti();
                    if ((await t.backtrace(1))[0].pc !== dest) throw Error("suppressed breakpoint");
                    if (typeof (hit as any).pause !== "undefined") throw Error("stop escaped");
                    resolve();
                } catch (e) { reject(e); }
            });
            void fmt.gdb("continue").catch(reject);
        });
    """)
    # Four user slots exhaust x86's bank. Also check reprogramming a
    # partially occupied bank when the return slot is available.
    for extra in ([], ["step_wait", "step_recursive", "step_blocked"]):
        check("steps", stop_on_call("step_driver") + f"""
            const arrived = createCompletion();
            dbg.hardwareBreakpoint("step_line", arrived.complete);
            for (const name of {json.dumps(extra)} as string[]) dbg.hardwareBreakpoint(name);
            await t.withPauseThis(thread => thread.nexti());
            await checkReturn();
            await fmt.gdb("continue");
            if (!await arrived.wait(1000)) throw Error("lost hardware slot");
        """)
    for op in ("await t.withPauseThis(thread => thread.finish());", "await t.withPauseThis(thread => thread.runToAddress(dest));"):
        check("steps", stop_on_call("step_driver") + "await t.withPauseThis(thread => thread.stepi());" + op + "await checkReturn();")
    check("steps", stop_on_call("step_driver") + """
        const arrived = createCompletion();
        dbg.softwareBreakpoint(dest, arrived.complete);
        await t.withPauseThis(thread => thread.nexti());
        await checkReturn();
        await fmt.gdb("continue");
        if (!await arrived.wait(1000)) throw Error("lost breakpoint");
    """)
    check("steps", stop_on_call("step_driver") + FULL_BANK + """
        const arrived = createCompletion();
        dbg.softwareBreakpoint(dest, hit => {
            hit.breakpoint.remove();
            checkCode();
            arrived.complete();
        });
        await t.withPauseThis(thread => thread.nexti());
        await checkReturn();
        await fmt.gdb("continue");
        if (!await arrived.wait(1000)) throw Error("shared user breakpoint lost");
    """)
    check("steps", stop_on_call("step_driver") + FULL_BANK + """
        let cancelled = false;
        await t.withPauseThis(thread => {
            void thread.nexti().catch(() => { cancelled = true; });
        });
        if (!cancelled) throw Error("unfinished step outlived scope");
        checkCode();
        await t.withPauseThis(thread => thread.nexti());
        await checkReturn(); checkCode();
    """)
    for bank in ("", FULL_BANK):
        check("steps", stop_on_call("step_driver") + bank + """
            const arrived = createCompletion();
            dbg.softwareBreakpoint("fixture_disassembly", arrived.complete);
            let interrupted = false;
            try { await t.withPauseThis(thread => thread.nexti()); } catch { interrupted = true; }
            if (!interrupted) throw Error("missed inner breakpoint");
            if (!await arrived.wait(1000)) throw Error("wrong breakpoint");
            if ((await t.backtrace(2))[1].pc !== dest) throw Error("wrong caller");
        """ + ("checkCode(); slots[0].remove();" if bank else "") + "await t.withPauseThis(thread => thread.runToAddress(dest)); await checkReturn();")
    for arg, reason in (("step-timeout", "deadline"), ("step-signal", "interrupted")):
        reply = check(arg, stop_on_call("step_blocked") + FULL_BANK + """
            const vars = {stage:0};
            try {
                await t.withPauseThis(async () => {
                    await fmt.gdb("set $stage=1; ni; set $stage=2", vars);
                });
            } catch (e) { console.log(String(e), vars.stage); }
            checkCode();
        """)
        [[message, stage]] = logs(reply)
        assert reason in message and stage == 1, reply
        if arg == "step-signal":
            assert any(s.get("signalName") == "SIGUSR1" for s in reply["paused_stops"]), reply
    stops = (("step-timeout", "deadline"), ("step-signal", "interrupted"))
    for (arg, reason), bank in product(stops, ("", FULL_BANK, FULL_BANK + 'await fmt.gdb("set next-fallback scratchpad");')):
        reply = check(arg, stop_on_call("step_blocked") + bank + """
            try { await t.withPauseThis(thread => thread.nexti()); throw Error("unexpected success"); }
            catch (e) { console.log(String(e)); }
        """ + ("checkCode();" if bank else "") + ("""
            if (!(await t.backtrace(4)).some(f => f.pc === dest)) throw Error("missing caller after timeout");
            const arrived = createCompletion();
            dbg.softwareBreakpoint("step_line", arrived.complete);
            dbg.memory.writeUint32((await dbg.requireSymbol("step_release")).address, 1);
            await fmt.gdb("continue");
            if (!await arrived.wait(1000)) throw Error("stale return point");
        """ if arg == "step-timeout" else ""))
        assert reason in logs(reply)[0][0], reply
        if arg == "step-signal":
            assert any(s.get("signalName") == "SIGUSR1" for s in reply["paused_stops"]), reply


def validate_pause_scopes(client, fixture, owned):
    pid = client.tool("run", path=fixture, arg=["attach-threads"], pause=False)["result"]["pid"]
    owned.add(pid)
    reply = client.script("""
        const end = Date.now() + 2000;
        while (dbg.threads().length < 2 && Date.now() < end) await sleep(5);
        const ids = dbg.threads().map(t => t.tid).reverse();
        const thread = dbg.thread(dbg.pid);
        let stale: any;
        console.log(await thread.withPauseThis(async t => {
            stale = t;
            await Promise.resolve();
            return [t.tid, !!(await dbg.findSymbol("main")), (await t.backtrace(1)).length];
        }));
        console.log(ids, await dbg.withPauseSome(ids, ts => ts.map(t => t.tid)));
        console.log(await dbg.withPauseAll(ts => ts.length));
        async function blocked(fn: () => unknown) {
            try { await fn(); } catch { return; }
            throw Error("unexpectedly allowed " + fn);
        }
        await blocked(() => stale.stepi());
        await blocked(() => dbg.withPauseSome([], () => {}));
        await blocked(() => dbg.withPauseSome([ids[0],ids[0]], () => {}));
        await blocked(() => dbg.withPauseSome([ids[0],2147483647], () => {}));
        await blocked(() => dbg.withPauseAll(() => { throw Error("release on throw"); }));
        await dbg.withPauseAll(async ts => {
            if ("dangerHoldThreadAndAsk" in ts[0]) throw Error("all-stop ask");
            await blocked(() => dbg.ask({}, 10));
            await blocked(() => dbg.waitExit(10));
            await blocked(() => dbg.process.waitOutput({timeoutMs:10}));
            await blocked(() => sleep(10));
            await blocked(() => createCompletion().wait(10));
            await blocked(() => setTimeout(() => {}, 10));
            await blocked(() => thread.withPauseThis(() => {}));
            await blocked(() => fmt.gdb("bt 1; interrupt"));
            await blocked(() => dbg.detach());
            await blocked(() => dbg.kill());
        });
        await thread.withPauseThis(async t => {
            await blocked(() => (t as any).dangerHoldThreadAndAsk("yes", {}, 10));
            await blocked(() => dbg.ask({}, 10));
        });
        if ("stepi" in thread || "pauseThread" in dbg || "waitStops" in dbg) throw Error("external control");
    """, result_wait_ms=5000)
    first, some, all_threads = logs(reply)
    assert first == [[pid, True, 1]] and len(some[0]) == 2 and some[0] == some[1], reply
    assert all_threads == [2] and not reply["paused_threads"] and not reply["waiting_inputs"], reply

    def running():
        for tid in some[0]:
            status = Path(f"/proc/{pid}/task/{tid}/status").read_text()
            assert re.search(r"^State:\s+[^tT\s]", status, re.M), status

    running()
    started = time.monotonic()
    reply = client.script("""
        try { await dbg.withPauseAll(() => new Promise<void>(() => {})); }
        catch (e) { console.log(String(e)); }
    """, result_wait_ms=0)
    assert time.monotonic() - started >= .65 and not reply["paused_threads"], reply
    running()
    if not logs(reply):
        reply = await_state(client, lambda r: bool(logs(r)))
    assert "PAUSE_TIMEOUT" in logs(reply)[0][0], reply

    reply = client.tool("script_run", result_wait_ms=3000, src="""
        await dbg.withPauseAll(async () => {
            await Promise.resolve();
            while (true) {}
        });
    """)
    assert reply["result"]["status"] == "failed" and "PAUSE_TIMEOUT" in str(reply), reply
    assert not reply["paused_threads"], reply
    running()

    question = """
        try {
            console.log(await dbg.thread(dbg.pid).withPauseThis(t =>
                t.dangerHoldThreadAndAsk("I understand this thread will remain paused while I think", {sample:1}, TIMEOUT)));
        } catch (e) { console.log((e as Error).message); }
    """
    for method, args, expected in (("reply_to_ask", {"data":"ok"}, "ok"),
                                    ("reject_ask", {"msg":"stop"}, "stop")):
        reply = client.script(question.replace("TIMEOUT", "3000"))
        [request] = reply["waiting_inputs"]
        assert reply["paused_threads"] == [pid] and request["tid"] == pid, reply
        assert "paused" in request["payload"]["warning"] and request["payload"]["request"] == {"sample":1}, reply
        reply = client.tool(method, handler=request["handler"], **args)
        assert logs(reply) == [[expected]] and not reply["paused_threads"], reply
        running()
    reply = client.script(question.replace("TIMEOUT", "25"))
    if reply["waiting_inputs"]:
        reply = await_state(client, lambda r: not r["waiting_inputs"])
    assert logs(reply) == [["input timed out"]] and not reply["paused_threads"], reply
    running()
    client.script("await dbg.kill();")
    owned.remove(pid)

    pid = client.tool("run", pause=True, path=fixture, arg=["child"])["result"]["pid"]
    owned.add(pid)
    reply = client.script("""
        await dbg.withPauseAll(ts => console.log(ts.length));
        const done = createCompletion();
        dbg.softwareBreakpoint("fixture_stop", async hit => {
            try { await dbg.ask({}, 10); } catch { console.log("blocked"); }
            hit.breakpoint.remove();
            done.complete();
        });
        await fmt.gdb("continue");
        console.log(await done.wait(2000), (await dbg.waitExit(2000)).kind);
    """, result_wait_ms=5000)
    assert logs(reply) == [[1], ["blocked"], [True, "exit"]] and not reply["paused_threads"], reply
    owned.remove(pid)


def validate_callback_filtering(client, fixture, owned):
    target = client.tool("run", pause=True, path=fixture, arg=[])
    pid = target["result"]["pid"]
    owned.add(pid)
    # A rejected command cannot release a launch stop. The repair must use this session.
    rejected = client.rpc("tools/call", name="script_run", arguments={
        "src": 'const s = m.global("packet"); await fmt.gdb("continue");'})
    text = rejected["content"][0]["text"]
    assert "Threads are paused" in text and "This script did not run" in text, rejected
    assert 'await dbg.requireSymbol("packet")' in text, rejected
    assert client.tool("status")["paused_threads"] == [pid], rejected
    for obsolete, hint in (
        ('await dbg.getSymbol("packet");', 'await dbg.requireSymbol("packet")'),
        ('const p = m.fromDwarf("Packet").at(0n); p.tail.$index(1);', "p.tail[i]"),
        ('const p = m.fromDwarf("Packet").at(0n); p.node.$index(0);', "p.node[i]"),
        ('dbg.softwareBreakpoint("fixture_stop").waitHits(1);', "createCompletion()"),
        ('dbg.softwareBreakpoint("fixture_stop", hit => console.log(hit.hitCount));', "++hits"),
        ('dbg.softwareBreakpoint("fixture_stop", null, {condition: () => false});', "Filter inside"),
    ):
        diagnostics = client.script(obsolete, invalid=True)["result"]["diagnostics"]
        assert any(hint in row["message"] for row in diagnostics), diagnostics
    # Structural typing allows extra properties on a variable. Reject stale
    # filters before installing an unfiltered breakpoint on the live target.
    reply = client.script("""
        const options = {tid: dbg.pid, condition: () => false};
        try { dbg.softwareBreakpoint("fixture_stop", null, options); }
        catch (e) { console.log(String(e).includes("callback")); }
        let hits = 0;
        const bp = dbg.softwareBreakpointOnce("fixture_stop", () => { ++hits; });
        console.log(await bp.waitHit(10), hits);
    """)
    assert logs(reply) == [[True], [False, 0]], reply
    assert "fixture_stop" not in client.tool("status")["result"]
    reply = client.script("""
        dbg.onSignal("SIGUSR1", hit => hit.setDecisionForCallbackEnd("deliverAndResume"));
        let hits = 0;
        const packet = await dbg.findSymbol("packet");
        if (!packet) throw Error("packet missing");
        const expected = packet.address;
        const second = createCompletion(), third = createCompletion();
        const point = dbg.softwareBreakpoint("fixture_stop", async hit => {
            if ("hitCount" in hit || "waitHits" in hit.breakpoint) throw Error("legacy hit API");
            const index = ++hits;
            if (index < 2) return;
            const reg = dbg.arch === "x86_64" ? "$rdi" : "$x0";
            const text = await fmt.gdb("p/x " + reg);
            if (BigInt(text.trim()) !== expected) throw Error("wrong callback register");
            (index === 2 ? second : third).complete();
        });
        try {
            await fmt.gdb("continue");
            console.log(await second.wait(3000), await third.wait(20), hits);
        } finally { point.remove(); }
    """)
    assert logs(reply) == [[True, False, 2]] and not reply["paused_threads"], reply
    printed = [row["value"]["text"] for row in reply["output"] if row["value"]["kind"] == "fmt"]
    assert len(printed) == 1 and printed[0].startswith("0x"), reply
    assert [(s["signalName"],s["paused"]) for s in reply["signals"]] == [("SIGUSR1",False)], reply
    os.kill(pid, signal.SIGKILL)
    reply = client.script("""
        const result = await dbg.waitExit(3000);
        if (result.kind !== "exit" || result.reason !== "signal") throw new Error(result.kind);
        console.log(result.signal);
    """)
    if not logs(reply):
        reply = await_state(client, lambda row: bool(logs(row)))
    assert logs(reply) == [[9]] and not reply["paused_threads"], reply
    owned.remove(pid)

    # A repeated probe must be retired on exit even when fewer hits arrive.
    pid = client.tool("run", pause=True, path=fixture, arg=["child"])["result"]["pid"]
    owned.add(pid)
    reply = client.script("""
        const tids: number[] = [];
        dbg.softwareBreakpoint("fixture_stop", hit => { tids.push(hit.thread.tid); });
        await fmt.gdb("continue");
        console.log((await dbg.waitExit(3000)).kind, tids);
    """, result_wait_ms=4000)
    assert reply["result"]["status"] == "completed" and logs(reply) == [["exit", [pid]]], reply
    owned.remove(pid)


def validate_start_options(client, fixture, owned):
    result = client.tool("run", path=fixture, arg=["child"], scratchpad=False)
    launch = result["result"]
    pid = launch["pid"]
    owned.add(pid)
    assert launch["reason"] == "exec" and result["paused_threads"] == [pid], result
    assert any("Paused at exec" in prompt for prompt in result["prompts"]), result
    assert launch["scratchpad_skipped"] and not launch["scratchpad"] and not launch["scratchpad_error"], result
    rejected = client.rpc("tools/call", name="script_run",
                          arguments={"run": {"path": fixture, "arg": ["child"]}, "src": "console.log(42);"})
    assert rejected["isError"] and "unknown field `run`" in rejected["content"][0]["text"], rejected
    result = client.script("await dbg.preloadDwarf(); console.log(dbg.pid, dbg.thread(dbg.pid).existsNow());")
    assert logs(result) == [[pid, True]] and result["paused_threads"] == [pid], result
    same = client.tool("attach", pid=pid)
    assert same["paused_threads"] == [pid] and same["result"]["scratchpad_skipped"], same
    assert not same["result"]["scratchpad"], same
    client.script("await dbg.prepareScratchPad(); await dbg.prepareScratchPad();")
    same = client.tool("attach", pid=pid)
    assert same["result"]["scratchpad"] and not same["result"]["scratchpad_skipped"], same
    reply = client.script("""
        const hit = createCompletion();
        const bp = dbg.softwareBreakpoint("fixture_stop", hit.complete);
        await fmt.gdb("continue");
        console.log(await hit.wait(2000), (await dbg.waitExit(2000)).kind);
    """, result_wait_ms=5000)
    assert logs(reply) == [[True, "exit"]], reply
    owned.remove(pid)


def validate_signal_policy(client, fixture, owned):
    def launch(mode):
        pid = client.tool("run", pause=True, path=fixture, arg=[mode])["result"]["pid"]
        owned.add(pid)
        return pid

    def heartbeat():
        reply = client.script("""
            const beat = (await dbg.requireSymbol("signal_beat")).address;
            console.log(dbg.memory.readUint32(beat));
        """)
        return logs(reply)[0][0]

    def check_progress():
        before = heartbeat()
        deadline = time.monotonic() + 3
        while heartbeat() <= before:
            assert time.monotonic() < deadline, client.tool("status")
            time.sleep(.01)

    exit_result = """
        if (e.kind !== "exit" || e.reason === "unknown") throw Error(e.kind);
        console.log(e.reason === "code" ? e.code : -e.signal);
    """
    wait_exit = "const e = await dbg.waitExit(3000);" + exit_result
    # A signal can arrive between the continue promise and its continuation.
    # Register before resume so that an active callback cannot race eventWait.
    resume_and_wait = """
        const exitEvent = dbg.waitExit(3000);
        await fmt.gdb("continue");
        const e = await exitEvent;
    """ + exit_result
    # Even a usually fatal signal can have a handler. No signal may disrupt finish.
    pid = launch("signal-handled")
    result = client.script("""
        dbg.softwareBreakpoint("signal_handled_call", async hit => {
            await hit.thread.finish();
            console.log("returned");
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [["returned"], [38]] and not result["signals"], result
    owned.remove(pid)

    # A failed step must leave this exact stop and its decision intact.
    for step in ("stepi", "finish"):
        pid = launch("signal-handled")
        result = client.script("""
            let count = 0;
            dbg.onSignal("SIGUSR1", async hit => {
                console.log(++count);
                hit.setDecisionForCallbackEnd("discardAndResume");
                if (count === 1) {
                    try { await hit.thread.""" + step + """(); } catch { return; }
                    throw Error("stepped through a pending signal");
                }
            });
        """ + resume_and_wait, result_wait_ms=5000)
        assert logs(result) == [[1], [94]] and not result["paused_threads"], result
        owned.remove(pid)

    # Consume exactly once, then use both GDB paths from the same callback.
    pid = launch("signal-repeat")
    result = client.script("""
        let count = 0;
        let old: any;
        dbg.onSignal("SIGUSR1", async hit => {
            const n = ++count;
            async function reject(fn: () => unknown) {
                try { await fn(); } catch { return; }
                throw Error("signal consumed twice or stepped before decision");
            }
            await reject(() => fmt.gdb("si"));
            if (n === 1) {
                old = hit.discardSignal;
                hit.discardSignal();
            } else {
                await reject(old);
                await hit.deliverSignalAndStep();
                if ((await hit.thread.backtrace(1))[0].symbol !== "on_signal")
                    throw Error("did not enter signal handler");
            }
            const alias: any = hit;
            await reject(() => alias.discardSignal());
            await reject(() => alias.deliverSignalAndStep());
            await reject(() => alias.setDecisionForCallbackEnd("discardAndResume"));
            await Promise.resolve();
            await hit.thread.fmt.gdb("si");
            await fmt.gdb("ni");
            console.log("stepped",n);
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [["stepped",1], ["stepped",2], [38]] and not result["paused_threads"], result
    owned.remove(pid)

    # The synthetic handler-entry SIGTRAP completes delivery, but a
    # subsequent SIGTRAP from the application still reaches its callback.
    pid = launch("signal-trap")
    result = client.script("""
        dbg.onSignal("SIGUSR1", async hit => {
            await hit.deliverSignalAndStep();
            console.log((await hit.thread.backtrace(1))[0].symbol);
        });
        dbg.onSignal("SIGTRAP", hit => {
            console.log("application trap");
            hit.setDecisionForCallbackEnd("discardAndResume");
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [["on_signal"], ["application trap"], [38]] and not result["paused_threads"], result
    owned.remove(pid)

    # Delivery can end the process instead of stopping in a handler.
    pid = launch("step-signal")
    result = client.script("""
        dbg.onSignal("SIGUSR1", async hit => {
            console.log("deliver");
            try { await hit.deliverSignalAndStep(); } catch {}
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [["deliver"], [-signal.SIGUSR1]] and not result["paused_threads"], result
    owned.remove(pid)

    # The handler must not run if we discard SIGUSR1 at the end of the callback.
    pid = launch("signal-handled")
    result = client.script("""
        dbg.onSignal("SIGUSR1", async hit => {
            hit.setDecisionForCallbackEnd("discardAndResume");
            await Promise.resolve();
            let denied = false;
            try { await fmt.gdb("si"); } catch (e) { denied = String(e).includes("Pending signal"); }
            if (!denied) throw Error("GDB stepped inside a signal handler");
            console.log((await hit.thread.backtrace(1)).length);
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [[1], [94]] and not result["paused_threads"], result
    owned.remove(pid)

    # A second decision cannot override the first, even through any, a saved method
    # or an await. A fresh delivery on the same TID has its own decision.
    pid = launch("signal-repeat")
    result = client.script("""
        let count = 0;
        dbg.onSignal("SIGUSR1", async hit => {
            const decide: any = hit.setDecisionForCallbackEnd;
            try { decide("invalid"); } catch (e) {}
            const first = ++count === 1 ? "discardAndResume" : "deliverAndResume";
            hit.setDecisionForCallbackEnd(first);
            await Promise.resolve();
            for (const action of [first, "discardAndStayPaused", "deliverAndResume"]) {
                try { decide(action); }
                catch (e) {
                    if (!String(e).includes("already set to " + first)) throw e;
                    console.log(hit.signalName, count);
                }
            }
            if (count === 2) hit.removeThisHandler();
        });
    """ + resume_and_wait, result_wait_ms=5000)
    assert logs(result) == [["SIGUSR1", 1]] * 3 + [["SIGUSR1", 2]] * 3 + [[38]], result
    assert not result["paused_threads"], result
    owned.remove(pid)

    # Two independent lookups share the same pending stop. A saved handle must
    # not be able to consume the next SIGUSR1, even in a later script.
    pid = launch("signal-repeat")
    client.script('dbg.onSignal("SIGUSR1", hit => {}); await fmt.gdb("continue");')
    await_state(client, lambda r: pid in r["paused_threads"])
    result = client.script("""
        const t = dbg.thread(dbg.pid);
        export const firstSignal = t.pendingSignal()!;
        const other = t.pendingSignal()!;
        console.log(firstSignal.signalName, firstSignal.signalNumber);
        firstSignal.discardAndStayPaused();
        console.log(t.pendingSignal() === undefined);
        try { other.deliverAndResume(); }
        catch (e) { console.log(String(e).includes("no longer pending")); }
    """)
    assert logs(result) == [["SIGUSR1", signal.SIGUSR1], [True], [True]], result
    client.tool("gdb", command="continue")
    await_state(client, lambda r: pid in r["paused_threads"])
    result = client.script("""
        try { $.firstSignal.discardAndResume(); }
        catch (e) { console.log(String(e).includes("no longer pending")); }
        const current = dbg.thread(dbg.pid).pendingSignal();
        if (!current) throw Error("missing second signal");
        current.deliverAndResume();
    """ + wait_exit, result_wait_ms=5000)
    assert logs(result) == [[True], [38]] and not result["paused_threads"], result
    owned.remove(pid)

    # The selected worker exits after its signal is discarded. A saved snapshot
    # must not change and the thread-specific point must not match another TID.
    pid = launch("signal-reset")
    client.script("""
        dbg.onSignal("SIGUSR2", hit => { console.log(hit.thread.tid); });
        await fmt.gdb("continue");
    """)
    stopped = await_state(client, lambda row: len(row["paused_threads"]) == 3)
    worker, = [s["tid"] for s in stopped["paused_stops"] if s.get("signalName") == "SIGUSR2"]
    reply = client.script(f"const tid = {worker};" + """
        const t = dbg.findThread(tid)!;
        const point = dbg.softwareBreakpoint("fixture_stop", null, {tid});
        const scoped = dbg.hardwareBreakpointOnce("fixture_stop", () => { throw Error("unexpected hit"); }, {tid});
        const all = dbg.softwareBreakpoint("fixture_sum");
        const before = all.listMatchingThreadIdsNow();
        try {
            console.log(t.existsNow(), point.listMatchingThreadIdsNow(), before.includes(tid));
            t.discardSignalAndResume();
            const end = Date.now() + 2000;
            while (t.existsNow() && Date.now() < end) await sleep(5);
            console.log(t.existsNow(), dbg.findThread(tid) === undefined, point.listMatchingThreadIdsNow(),
                all.listMatchingThreadIdsNow().includes(tid), before.includes(tid), Object.isFrozen(before));
            if (scoped.listMatchingThreadIdsNow().length) throw Error("stale hardware breakpoint");
        } finally { scoped.remove(); point.remove(); all.remove(); }
        console.log(all.listMatchingThreadIdsNow());
        dbg.memory.writeUint32((await dbg.requireSymbol("signal_go")).address, 1);
    """, result_wait_ms=4000)
    assert logs(reply) == [[True, [worker], True], [False, True, [], False, True, True], [[]]], reply
    stopped = await_state(client, lambda r: len(r["paused_threads"]) == 2)
    assert any(s["reason"] == "fatal_signal" for s in stopped["paused_stops"]), stopped
    result = client.script("dbg.thread(dbg.pid).discardSignalAndResume();" + wait_exit, result_wait_ms=5000)
    assert logs(result) == [[39]] and not result["paused_threads"], result
    owned.remove(pid)

    # A genuine access fault must stop a concurrently running heartbeat.
    pid = launch("signal-fault")
    client.tool("gdb", command="continue")
    stopped = await_state(client, lambda r: len(r["paused_threads"]) == 2)
    reasons = {s["tid"]: s["reason"] for s in stopped["paused_stops"]}
    assert reasons[pid] == "fatal_signal" and "signal_peer" in reasons.values(), stopped
    assert any("SIGSEGV" in p and f"dbg.thread({pid})" in p for p in stopped["prompts"]), stopped
    before = heartbeat()
    assert logs(client.script("console.log(dbg.thread(dbg.pid).status)")) == [["t"]]
    held = client.tool("gdb", command="continue", error=True)
    assert "pending" in held["error"].lower(), held
    time.sleep(.06)
    assert before > 0 and heartbeat() == before and held["paused_threads"] == stopped["paused_threads"], held
    result = client.script("dbg.thread(dbg.pid).deliverSignalAndResume();" + wait_exit, result_wait_ms=5000)
    assert logs(result) == [[-signal.SIGSEGV]] and not result["paused_threads"], result
    owned.remove(pid)

    # Explicit callbacks win. Check that resolving the later crash only thaws
    # previously running peers and preserves both independent stops.
    pid = launch("signal-reset")
    client.script("""
        dbg.onSignal("SIGUSR2", hit => hit.setDecisionForCallbackEnd("discardAndStayPaused"));
        await fmt.gdb("continue");
    """)
    previous = await_state(client, lambda r: len(r["paused_threads"]) == 1)
    peer, = previous["paused_threads"]
    assert peer != pid, previous
    check_progress()
    client.script('dbg.memory.writeUint32((await dbg.requireSymbol("signal_go")).address, 1);')
    stopped = await_state(client, lambda r: len(r["paused_threads"]) == 3)
    assert any(s["reason"] == "fatal_signal" and s.get("signalName") == "SIGSEGV"
               for s in stopped["paused_stops"]), stopped
    held = client.script("dbg.thread(dbg.pid).discardSignalAndStayPaused();")
    assert set(held["paused_threads"]) == {pid, peer}, held
    check_progress()
    result = client.script('await fmt.gdb("continue");' + wait_exit, result_wait_ms=5000)
    assert logs(result) == [[39]], result
    owned.remove(pid)

    # Kernel job control still stops and continues the target without an AI decision.
    pid = launch("signal-control")
    client.tool("gdb", command="continue")
    check_progress()
    os.kill(pid, signal.SIGSTOP)
    time.sleep(.08)
    before = heartbeat()
    time.sleep(.06)
    assert heartbeat() == before
    os.kill(pid, signal.SIGCONT)
    check_progress()
    state = client.tool("shell", command=":")
    assert not state["paused_threads"] and not state["signals"], state
    # An exit during compilation correctly invalidates a script's target.
    # Observe the exit before compiling the query for the recorded status.
    def wait_external_exit(pid, sig):
        os.kill(pid, sig)
        await_state(client, lambda r: any(e["kind"] == "exit" and e.get("scope") == "process"
            and e["tid"] == pid and e.get("signal") == sig for e in r["session"]["events"]))
        return client.script(wait_exit, result_wait_ms=5000)

    result = wait_external_exit(pid, signal.SIGTERM)
    assert logs(result) == [[-signal.SIGTERM]], result
    owned.remove(pid)

    # Attach to a service that installed both dispositions before we arrived.
    with subprocess.Popen([fixture, "attach-signals"], stdout=subprocess.PIPE, text=True) as target:
        try:
            assert target.stdout.readline().strip() == "ready"
            client.tool("attach", pid=target.pid)
            for sig in (signal.SIGUSR2, signal.SIGUSR1):
                os.kill(target.pid, sig)
                check_progress()
            result = client.script('console.log(dbg.memory.readUint32((await dbg.requireSymbol("signal_count")).address));')
            assert logs(result) == [[1]] and not result["paused_threads"] and not result["pending_events"], result
            os.kill(target.pid, signal.SIGABRT)
            stopped = await_state(client, lambda r: bool(r["paused_threads"]))
            assert stopped["paused_stops"][0]["reason"] == "fatal_signal", stopped
            result = wait_external_exit(target.pid, signal.SIGKILL)
            assert logs(result) == [[-signal.SIGKILL]] and not result["paused_threads"], result
            assert target.wait(timeout=3) == -signal.SIGKILL
        finally:
            if target.poll() is None:
                target.kill()


def validate_fault_and_kill(client, fixture, owned):
    result = client.tool("run", pause=True, path=fixture, arg=["fault"])
    pid = result["result"]["pid"]
    owned.add(pid)
    hit = client.script("""
        dbg.onSignal("SIGSEGV", hit => console.log("callback", hit.signalName, hit.faultAddress === 0n));
        await fmt.gdb("continue");
        await sleep(100);
    """)
    reported = hit["signals"]
    if not logs(hit):
        tail = await_state(client, lambda row: bool(row["paused_threads"]))
        tail["output"] = hit["output"] + tail["output"]
        reported += tail["signals"]
        hit = tail
    assert logs(hit) == [["callback","SIGSEGV",True]] and hit["paused_threads"] == [pid], hit
    assert [(sig["signalName"], sig["paused"]) for sig in reported] == [("SIGSEGV", True)], hit
    time.sleep(.1)
    still = client.tool("shell", command=":")
    assert still["paused_threads"] == [pid] and not still["signals"] and still["pending_events"] == 1, still
    assert still["paused_stops"][0]["reason"] == "fatal_signal", still
    suppressed = client.script("dbg.thread(dbg.pid).discardSignalAndStayPaused();")
    assert suppressed["paused_threads"] == [pid] and not suppressed["signals"], suppressed
    killed = client.script("await dbg.kill();")
    assert not killed["paused_threads"] and not killed["signals"], killed
    assert client.web_snapshot(error=True)["error"], killed
    deadline = time.monotonic() + 3
    while Path(f"/proc/{pid}").exists():
        assert time.monotonic() < deadline, pid
        time.sleep(.02)
    owned.remove(pid)

    with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE, text=True) as target:
        try:
            assert target.stdout.readline().strip() == "ready"
            client.tool("attach", pid=target.pid)
            os.kill(target.pid, signal.SIGUSR1)
            waiting = await_state(client, lambda row: bool(row["signals"]))
            assert waiting["signals"][0]["signalName"] == "SIGUSR1" and waiting["paused_threads"] == [target.pid], waiting
            untraced = client.script("await dbg.kill(15);")
            assert not untraced["paused_threads"], untraced
            assert target.wait(timeout=3) == -signal.SIGTERM
        finally:
            if target.poll() is None:
                target.kill()


def validate_simultaneous_stops(client_exe, socket, fixture, server_pid, directory, owned):
    def wait_state(pid, expected):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            line = next(line for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                        if line.startswith("State:"))
            if line.split()[1] == expected:
                return
            time.sleep(.002)
        raise AssertionError((pid, expected, line))

    with ExitStack() as resources, ThreadPoolExecutor(max_workers=2) as pool:
        sessions = []
        for index in range(2):
            client = Client(client_exe, socket, "concurrent-session-" + os.urandom(16).hex())
            resources.callback(client.close)
            paths = [directory / f"{name}-{index}" for name in ("gate", "ready")]
            pipes = []
            for path in paths:
                os.mkfifo(path)
                fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
                resources.callback(os.close, fd)
                pipes.append(fd)
            launched = client.tool("run", pause=True, path=fixture, arg=["simultaneous", *map(str, paths)])
            pid = launched["result"]["pid"]
            owned.add(pid)
            client.script("""
                export const gates = Array.from({length:8}, () => createCompletion());
                export const state = {count:0};
                dbg.softwareBreakpoint("fixture_stop", () => gates[state.count++].complete());
            """)
            sessions.append((client, pid, *pipes))

        for count in range(1, 9):
            waits = [pool.submit(client.tool, "script_run", result_wait_ms=12000, src=f"""
                {'await fmt.gdb("continue");' if count == 1 else ""}
                if (!await $.gates[{count - 1}].wait(10000)) throw Error("gate timeout");
                console.log($.state.count);
            """) for client, _, _, _ in sessions]
            for _, _, _, ready in sessions:
                assert select.select([ready], [], [], 6)[0] and os.read(ready, 1) == b"R"
            # Hold every server thread while both targets enter a real ptrace-stop.
            # SIGCHLD can now coalesce. The pending RPCs must finish without a status poll.
            os.kill(server_pid, signal.SIGSTOP)
            try:
                wait_state(server_pid, "T")
                for _, _, gate, _ in sessions:
                    os.write(gate, b"G")
                for _, pid, _, _ in sessions:
                    wait_state(pid, "t")
            finally:
                os.kill(server_pid, signal.SIGCONT)
            for (_, pid, _, _), future in zip(sessions, waits):
                reply = future.result(timeout=4)
                assert reply["result"]["status"] == "completed" and not reply["paused_threads"], reply
                assert logs(reply) == [[count]], reply
        # No target stop or subsequent command will wake these scripts. Only
        # the target's stdout pipe becomes readable, well before its deadline.
        outputs = [pool.submit(client.tool, "script_run", result_wait_ms=12000, src="""

            const output = await dbg.process.waitOutput({timeoutMs:10000});
            console.log(output.stdout, output.timedOut);
        """) for client, _, _, _ in sessions]
        for _, _, _, ready in sessions:
            assert select.select([ready], [], [], 6)[0] and os.read(ready, 1) == b"R"
        for _, _, gate, _ in sessions:
            os.write(gate, b"O")
        for (_, pid, _, _), future in zip(sessions, outputs):
            reply = future.result(timeout=4)
            assert logs(reply) == [[f"output {pid}\n", False]], reply
        for client, pid, _, _ in sessions:
            client.script("await dbg.kill();")
            owned.remove(pid)
    print("validated simultaneous stops in two sessions (8 rounds)", flush=True)


def validate_attach(client, fixture, client_exe, socket, token, lease):
    # Use an external single-threaded service. Each reply must come from work
    # done after the preceding debugger call, even when a callback timed out.
    with subprocess.Popen([fixture, "attach-progress"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as service:
        def request(value):
            service.stdin.write(value)
            service.stdin.flush()
            assert select.select([service.stdout], [], [], 3)[0], "service did not respond"
            assert service.stdout.read(1) == value
        try:
            assert service.stdout.readline() == b"ready\n"
            request(b"a")
            reply = client.tool("attach", pid=service.pid, scratchpad=False)
            assert not reply["paused_threads"] and reply["result"]["scratchpad_skipped"], reply
            client.script("await dbg.preloadDwarf();")
            assert not client.tool("attach", pid=service.pid)["result"]["scratchpad"]
            other = Client(client_exe, socket, "other-owner-" + os.urandom(16).hex())
            try:
                conflict = other.tool("attach", pid=service.pid, error=True)
                assert "already traced by this aidbg-server" in conflict["error"] and "connect(" in conflict["error"], conflict
            finally:
                other.close()
            request(b"b")
            client.tool("gdb", command="set $probe=&packet; p $probe->length")
            reply = client.script('console.log(await fmt.gdb("p $probe->tail[1]"));')
            assert logs(reply) == [["9"]] and not reply["paused_threads"], reply
            request(b"k")
            # A looping command cannot wait for a second request to release this thread.
            reply = client.script("""
                try {
                    await dbg.thread(dbg.pid).withPauseThis(async () => {
                        await fmt.gdb("while 1; end");
                    });
                } catch (e) { console.log(String(e).includes("budget")); }
            """)
            assert logs(reply) == [[True]] and not reply["paused_threads"], reply
            request(b"l")
            client.tool("gdb", command="detach")
            request(b"m")
            client.tool("attach", pid=service.pid, scratchpad=False)
            reply = client.tool("gdb", command="p $probe; p $")
            assert "unknown binding $probe" in str(reply) and "no such value" in str(reply), reply
            request(b"n")
            # The service is blocked in read(), but the debugger has not stopped it.
            # The same thread handle inside withPauseThis must see the actual stop.
            reply = client.script("""const t = dbg.thread(dbg.pid);
for (let i = 0; i < 3; i++) console.log((await t.eval("packet.length")).value);
await t.withPauseThis(async () => console.log((await t.eval("packet.length")).value));
try { await t.eval("missing_aidbg_local"); } catch (e) { console.log("unavailable"); }
if ((await t.eval("6 * 7")).value !== 42 || (await t.eval("0 && counted()")).value !== 0)
    throw new Error("unexpected constant result");
""")
            warnings = [row["value"] for row in reply["output"] if row["value"].get("action") == "evalRunning"]
            assert [(w["line"], w["tid"]) for w in warnings] == [(2, service.pid), (4, service.pid)], reply
            assert logs(reply) == [[3]] * 4 + [["unavailable"]] and not reply["paused_threads"], reply
            request(b"v")
            validate_help_live(client, service.pid, request)
            # Run the guide verbatim against a live service, including its success path.
            section = client.quick_start.split("## Collect breakpoint results\n", 1)[1]
            section = section.split("### Repeated hits", 1)[1]
            snippet = section.split("```ts\n", 1)[1].split("```", 1)[0]
            reply = client.script(snippet, result_wait_ms=0)
            wait_probe_installed(client, reply)
            script_id = reply["result"]["script_id"]
            request(b"1")
            pending = client.tool("script_wait", script_id=script_id, result_wait_ms=10)
            assert pending["running_scripts"] and not logs(pending), pending
            request(b"2")
            reply = client.tool("script_wait", script_id=script_id, result_wait_ms=2000)
            assert reply["result"]["status"] == "completed" and not reply["paused_threads"], reply
            assert len(logs(reply)) == 1 and "fixture_stop" in str(logs(reply)), reply
            request(b"3")
            # Make an outer timer due while a real asynchronous hit still owns
            # the stop. A timer continuation must not inherit the hit's ban on waits.
            for finish, wait in product(("await hit.thread.finish();", 'await fmt.gdb("finish");'), (
                """const end = dbg.monotonicMs() + 2000;
                   while (!returned && dbg.monotonicMs() < end) await sleep(4);""",
                """if (!await done.wait(2000)) throw Error("completion timed out");""",
            )):
                reply = client.script("""
                    const done = createCompletion();
                    let returned = false;
                    const point = dbg.softwareBreakpoint("fixture_stop", async hit => {
                        const until = dbg.monotonicMs() + 15;
                        while (dbg.monotonicMs() < until) {}
                        done.complete();
                        """ + finish + """
                        for (const wait of [() => sleep(1), () => done.wait(0)]) {
                            try { await wait(); } catch (e) {
                                if (String(e).includes("finish the pause or hit callback")) continue;
                                throw e;
                            }
                            throw Error("allowed a wait inside an async hit");
                        }
                        returned = true;
                    });
                    try {
                        """ + wait + """
                        if (!returned) throw Error("resumed before the hit finished");
                        await sleep(1);
                        console.log("released");
                    } finally { point.remove(); }
                """, result_wait_ms=0)
                wait_probe_installed(client, reply)
                request(b"h")
                reply = client.tool("script_wait", script_id=reply["result"]["script_id"], result_wait_ms=3000)
                assert reply["result"]["status"] == "completed" and logs(reply) == [["released"]], reply
                assert not reply["paused_threads"] and not reply["running_scripts"], reply
                request(b"i")
            reply = client.script("""
                export const finished = createCompletion();
                export const probe = dbg.softwareBreakpoint("fixture_stop", async () => {
                    await new Promise<void>(() => {});
                    finished.complete();
                });
            """)
            request(b"d")
            reply = client.script("console.log(await $.finished.wait(20)); $.probe.remove();")
            assert logs(reply) == [[False]] and "PAUSE_TIMEOUT" in str(reply) and not reply["paused_threads"], reply
            request(b"e")
            reply = client.script("""
                await dbg.thread(dbg.pid).withPauseThis(t =>
                    t.dangerHoldThreadAndAsk("I understand this thread will remain paused while I think", {}, 3000));
            """)
            assert reply["paused_threads"] == [service.pid], reply
            handler = reply["waiting_inputs"][0]["handler"]
            assert not client.tool("reply_to_ask", handler=handler, data="ok")["paused_threads"]
            request(b"f")
            client.script("await dbg.detach();")
            request(b"g")
        finally:
            service.kill()

    with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE, text=True) as target:
        try:
            assert target.stdout.readline().strip() == "ready"
            reply = client.tool("attach", pid=target.pid)
            assert not reply["paused_threads"], reply
            if lease:
                previous_status = client.tool("status")["result"]
                # Stay disconnected beyond the former 30 s lease, both with
                # an idle target and with a native call still in progress.
                client.close()
                with subprocess.Popen([fixture, "attach"], stdout=subprocess.PIPE) as peer:
                    key = "lease-call-" + os.urandom(16).hex()
                    other = Client(client_exe, socket, key)
                    try:
                        assert peer.stdout.readline() == b"ready\n"
                        other.tool("attach", pid=peer.pid)
                        pending = other.script('console.log((await dbg.thread(dbg.pid).evalAllowTargetCalls("fixture_delayed_call(33000)")).text)', result_wait_ms=250)
                        assert pending["result"]["status"] == "wait_timeout", pending
                        other.close()
                        time.sleep(31)
                        client = Client(client_exe, socket, token, resume=True, web=True)
                        assert client.tool("status")["result"] == previous_status
                        other = Client(client_exe, socket, key, resume=True)
                        done = other.tool("script_wait", script_id=pending["result"]["script_id"], result_wait_ms=5000)
                        assert logs(done) == [["42"]] and not done["paused_threads"], done
                        other.script("await dbg.detach()")
                    finally:
                        peer.kill()
                        other.close()
                reply = client.web_snapshot()
                assert not reply["paused_threads"], reply
            client.script("await dbg.detach();")
        finally:
            target.kill()
            client.close()


def validate_storage_rules(client, fixture, library, directory, owned):
    # Same basename and build ID in two distinct mapped objects. The local
    # storage symbol and DWARF disappear from the stripped copy.
    from shutil import copy2
    first = directory / "with-symbols" / "libstore.so"
    second = directory / "without-symbols" / "libstore.so"
    for dest in (first, second):
        dest.parent.mkdir()
        copy2(library, dest)
    subprocess.run(["strip", "--strip-all", second], check=True)
    sections = subprocess.check_output(["readelf", "-SW", second])
    assert b".symtab" not in sections and b".debug_info" not in sections

    def launch(*paths):
        pid = client.tool("run", path=fixture, arg=["storage", *map(str, paths)], pause=True)["result"]["pid"]
        owned.add(pid)
        reply = client.tool("script_run", result_wait_ms=15000, src=RUN_TO + '''
            await runTo("fixture_stop");
            const slots = (await dbg.requireSymbol("storage_words")).address;
            const firstWord = dbg.memory.readPointer(slots);
            const locator = m.storageLocation(firstWord);
            console.log(String(firstWord),locator.buildId,String(locator.offset));
        ''')
        assert reply["result"]["status"] == "completed", reply
        address, build, offset = logs(reply)[0]
        return pid, int(address), build, int(offset)

    def finish(pid):
        client.script("await dbg.kill();")
        owned.remove(pid)

    pid, original, build, offset = launch(first)
    rule = directory / "storage-offset.ts"
    rule.write_text(f'const addr = m.annotate({{buildId:"{build}",offset:{offset}n}},m.u32());'
                    'console.log(String(addr),m.storageAt(addr)?.$format());')
    finish(pid)
    pid, stripped, build2, offset2 = launch(second)
    assert (build, offset) == (build2, offset2)
    # This test also runs on hosts where ASLR is disabled.
    replay = client.tool("script_run", server=str(rule), result_wait_ms=5000)
    assert logs(replay) == [[str(stripped), "305419896"]], replay
    finish(pid)
    multi_probe = '''
        const slots = (await dbg.requireSymbol("storage_words")).address;
        const a = dbg.memory.readPointer(slots), b = dbg.memory.readPointer(slots+8n);
        const loc = m.storageLocation(a), locB = m.storageLocation(b);
        if (!loc.offset || loc.buildId !== locB.buildId || loc.offset !== locB.offset || a === b) throw Error("fixture layout");
        const offset = loc.offset;
        let ambiguous = false, symbolAmbiguous = false;
        try { m.annotate(loc,m.u32()); } catch { ambiguous = true; }
        try { m.annotate({buildId:loc.buildId,symbol:"duplicate_global"},m.u32()); } catch { symbolAmbiguous=true; }
        const baseA = a - offset, baseB = b - offset;
        const aa = m.annotate({...loc,instance:baseA},m.u32());
        const bb = m.annotate({...loc,instance:baseB},m.u8());
        const named = m.annotate({buildId:loc.buildId,symbol:"duplicate_global",instance:baseB},m.i32());
        console.log(ambiguous,symbolAmbiguous,aa===a,bb===b,m.storageAt(a)?.$format(),
                    m.storageAt(b)?.$format(),m.storageAt(named)?.$format());
    '''
    expected = [[True, True, True, True, "305419896", "121", "1"]]
    pid, _, _, _ = launch(first, second)
    reply = client.tool("script_run", src=multi_probe, result_wait_ms=10000)
    assert logs(reply) == expected, reply
    finish(pid)
    # glibc can map the very same file twice in separate link namespaces.
    if "CS_GNU_LIBC_VERSION" in os.confstr_names and os.confstr("CS_GNU_LIBC_VERSION"):
        pid, _, _, _ = launch(second, second)
        reply = client.tool("script_run", src=multi_probe, result_wait_ms=10000)
        assert logs(reply) == expected, reply
        ambiguous = client.elf(module=str(second), error=True)
        bases = re.findall(r"0x[0-9a-f]+", ambiguous)
        assert len(set(bases)) == 2 and "2 load instances" in ambiguous, ambiguous
        locations = []
        for base in bases:
            result = client.elf(module=str(second), instance=base,
                                 view="sections", name=".text")
            assert result["instance"]["base"] == base, result
            locations.append(result["items"][0]["runtime_address"])
        assert None not in locations and len(set(locations)) == 2, locations
        dump = str(directory / "storage-instances.zst")
        client.tool("script_run", src=f'await dbg.coredump({json.dumps(dump)},"full");', result_wait_ms=15000)
        finish(pid)
        client.tool("core_open", path=dump, executable=fixture)
        replay = client.tool("script_run", src=multi_probe, result_wait_ms=10000)
        assert logs(replay) == expected, replay
    print(f"verified storage rule replay: module relocated={original != stripped}, two instances", flush=True)


def validate_known_issues(client, fixture, owned, directory):
    unknown = client.rpc("tools/call", protocol_error=True, name="debug_backtrace", arguments={})
    assert "tools/list" in unknown["message"] and "script_run" in unknown["message"], unknown
    hints = client.script("""
        dbg.softwareBreakpoint("fixture_stop", hit => console.log(hit.frames));
        dbg.resume();
        console.error("message");
        console.log(process.pid);
    """, invalid=True)
    messages = " ".join(row["message"] for row in hints["result"]["diagnostics"])
    for hint in ("hit.thread.backtrace()", "withPauseThis", "console.log(value)", "dbg.pid"):
        assert hint in messages, messages

    script = directory / "script.ts"
    script.write_text('console.log(typeof fmt.print === "function"); fmt.print("源码文件", 42);', encoding="utf-8")
    for location in ({"client": os.path.relpath(script)}, {"server": str(script)}):
        loaded = client.tool("script_run", result_wait_ms=5000, **location)
        assert loaded["result"]["status"] == "completed" and logs(loaded) == [[True]], loaded
        assert any(row["value"].get("text") == "源码文件 42" and row["value"]["kind"] == "fmt"
                   for row in loaded["output"]), loaded
    for arguments in ({}, {"src": "", "client": str(script)}, {"client": str(script), "server": str(script)}):
        rejected = client.rpc("tools/call", name="script_run", arguments=arguments)
        assert rejected["isError"] and "supply exactly one" in rejected["content"][0]["text"], rejected
    script.write_bytes(b" " * (64 * 1024 + 1))
    rejected = client.rpc("tools/call", name="script_run", arguments={"client": str(script)})
    assert rejected["isError"] and "exceeds 65536 bytes" in rejected["content"][0]["text"], rejected

    launched = client.tool("run", pause=True, path=fixture, arg=["child"])
    pid = launched["result"]["pid"]
    owned.add(pid)
    large = client.tool("script_run", result_wait_ms=5000, src="""
        const at = (await dbg.requireSymbol("fixture_disassembly")).address;
        const rows = dbg.disassemble(at, 1024);
        let rejected = false;
        try { dbg.disassemble(at, 1025); }
        catch (error) { rejected = String(error).includes("1..=1024"); }
        console.log(rows.length, rejected, rows.every(row =>
            typeof row.address === "bigint" && row.bytes instanceof Uint8Array && Array.isArray(row.references)));
        fmt.disassemble(at, 1024);
    """)
    assert logs(large) == [[1024, True, True]], large
    output = collect_pages(client, large)
    formatted = "\n".join(row["value"]["text"] for row in output if row["value"]["kind"] == "fmt")
    assert len(re.findall(r"(?m)^0x[\da-f]+  ", formatted)) == 1024, large
    whole = client.tool("script_run", result_wait_ms=5000, src="""
        const symbol = await dbg.requireSymbol("fixture_disassembly");
        const rows = dbg.disassemble("fixture_disassembly");
        const last = rows[rows.length - 1];
        console.log(rows.length, rows[0].address === symbol.address,
                    last.address + BigInt(last.bytes.length) === symbol.address + BigInt(symbol.size!),
                    dbg.disassemble(symbol.address).length);
        fmt.disassemble("fixture_disassembly");
    """)
    assert whole["result"]["status"] == "completed", whole
    [[whole_count, exact_start, exact_end, address_count]] = logs(whole)
    assert whole_count > 1024 and exact_start and exact_end and address_count == 16, whole
    formatted = "\n".join(row["value"]["text"] for row in collect_pages(client, whole) if row["value"]["kind"] == "fmt")
    assert len(re.findall(r"(?m)^0x[\da-f]+  ", formatted)) == whole_count, whole
    for command, count in (("disassemble fixture_disassembly", whole_count),
                           ("x/1024i fixture_disassembly", 1024)):
        large = client.tool("gdb", command=command)
        output = collect_pages(client, large)
        formatted = "\n".join(row["value"]["text"] for row in output if row["value"]["kind"] == "fmt")
        assert len(re.findall(r"(?m)^0x[\da-f]+  ", formatted)) == count, large
    with_source = client.tool("gdb", command="disassemble /m fixture_disassembly")
    assert with_source["result"]["status"] == "completed", with_source
    formatted = "\n".join(row["value"]["text"] for row in collect_pages(client, with_source) if row["value"]["kind"] == "fmt")
    source_lines = re.findall(r"(?m)^.+session_fixture\.c:\d+$", formatted)
    assert 0 < len(source_lines) < 20 and len(re.findall(r"(?m)^0x[\da-f]+  ", formatted)) == whole_count, with_source
    for name, limit in (("fixture_dense_disassembly", "2048 instruction limit"),
                        ("fixture_oversized_disassembly", "16 KiB limit")):
        bounded = client.script(f"""
            const name = {json.dumps(name)};
            const limit = {json.dumps(limit)};
            for (const disassemble of [dbg.disassemble, fmt.disassemble]) {{
                try {{ disassemble(name); }}
                catch (error) {{ console.log(error instanceof RangeError && error.message.includes(limit)); }}
            }}
            console.log(dbg.disassemble(name, 1).length);
        """, result_wait_ms=5000)
        assert logs(bounded) == [[True], [True], [1]], bounded
        rejected = client.rpc("tools/call", name="gdb", arguments={"command": f"disassemble /m {name}"})
        assert rejected["content"][0]["text"].startswith("Error: ") and limit in rejected["content"][0]["text"], rejected
    reply = client.tool("script_run", result_wait_ms=5000, src="""
        const at = (await dbg.requireSymbol("fixture_sum")).address;
        const instructions = dbg.disassemble(at, 3);
        console.log(instructions.map(row => "0x" + row.address.toString(16)));
        fmt.disassemble(at, 3);

        const loader = await dbg.findSymbol("_dl_debug_state");
        const loaderBytes = () => loader && String(dbg.memory.readBytes(loader.address, 4));
        const original = loaderBytes();
        try {
            dbg.pendingBreakpoint("fixture_existing_trap", null);
            throw new Error("unexpected registration success");
        } catch (error) {
            if (!String(error).includes("already contains the trap instruction")) throw error;
        }
        console.log(loaderBytes() === original);
        const bound = createCompletion();
        dbg.pendingBreakpoint("fixture_stop", bound.complete);
        await fmt.gdb("continue");
        console.log(await bound.wait(3000));
        const exit = await dbg.waitExit(3000);
        console.log(exit.kind === "exit" && exit.reason === "code" && exit.code);
        dbg.pendingBreakpoint("fixture_linked", null, {module:"session-test.so"});
    """)
    assert reply["result"]["status"] == "failed", reply
    addresses, rollback, bound, exited = logs(reply)
    formatted = next(row["value"]["text"] for row in reply["output"] if row["value"]["kind"] == "fmt")
    assert len(addresses[0]) == 3 and addresses[0] == re.findall(r"(?m)^(0x[\da-f]+)  ", formatted), reply
    assert [rollback, bound, exited] == [[True], [True], [23]], reply
    issue = next(row["value"] for row in reply["output"] if row["value"]["kind"] == "script_error")
    assert all(part in issue["message"] for part in (
        f"PID {pid}", "fixture_linked", "session-test.so", "bind pending breakpoint", "target exited",
    )), issue
    assert (issue["line"], issue["column"], issue["sourceLine"].strip()) == (
        23, 13, 'dbg.pendingBreakpoint("fixture_linked", null, {module:"session-test.so"});'
    ), issue
    assert "fixture_linked" not in client.tool("status")["result"], reply
    owned.remove(pid)

    failing_line = '\tthrow new Error("runtime evidence");'
    source = "await sleep(20);\r\n" + failing_line
    accepted = client.tool("script_run", result_wait_ms=0, src=source)
    script_id = accepted["result"]["script_id"]
    failed = client.rpc("tools/call", name="script_wait", arguments={"script_id": script_id, "result_wait_ms": 5000})
    output = failed["content"][0]["text"]
    assert failed["isError"] and "runtime evidence" in output, failed
    column = failing_line.index("Error") + 1
    assert f"script-{script_id}.ts:2:{column}\n  {failing_line}\n" in output, output
    assert "^" not in output and "at " in output, output

    launched = client.tool("run", pause=True, path=fixture, arg=["frame-fields"])
    pid = launched["result"]["pid"]
    owned.add(pid)
    reply = client.tool("script_run", result_wait_ms=5000, src=RUN_TO + """
        await runTo("fixture_stop");
        const thread = dbg.thread(dbg.pid);
        console.log((await thread.eval("local.length", {frame:1})).value, (await thread.eval("local.length", {frame:2})).value);
        await fmt.gdb("frame 1; p local.length; up; p/x local.length; down; p local.length");
        if ((await m.typeOfVar("local"))?.$size !== m.fromDwarf("Packet").$size || await m.typeOfVar("argument") !== undefined)
            throw Error("typeOfVar ignored the selected caller frame");
        await fmt.gdb("continue");
        const exit = await dbg.waitExit(3000);
        console.log(exit.kind === "exit" && exit.reason === "code" && exit.code);
    """)
    assert reply["result"]["status"] == "completed", reply
    assert logs(reply) == [[17, 42], [23]], reply
    output = [row["value"]["text"] for row in reply["output"] if row["value"]["kind"] == "fmt"]
    assert output[1::2] == ["17", "0x2a", "17"], reply
    owned.remove(pid)
    print("verified API hints, disassembly, pending breakpoint rollback, source diagnostics, and outer-frame fields",
          flush=True)


def validate_process_lifecycle(client, fixture, library, owned, *, verify_frame_values=True):
    def launch(*args, scratchpad=True):
        result = client.tool("run", scratchpad=scratchpad, path=fixture, arg=list(args))
        pid = result["result"]["pid"]
        owned.add(pid)
        return pid

    def check(source, expected):
        reply = client.script(source)
        if len(logs(reply)) < len(expected):
            tail = await_state(client, lambda row: not row["running_scripts"])
            reply["output"] += tail["output"]
        assert logs(reply) == expected, reply
        return reply

    parent = launch("kid", scratchpad=False)
    check(WAIT_FOR_STOP + """
        const parent = dbg.pid;
        const bound = createCompletion();
        const pending = dbg.pendingBreakpoint("fixture_stop", bound.complete);
        if (pending.address === null) throw new Error("initial symbol was not bound");
        const beforeFork = dbg.hardwareBreakpointOnce("fixture_sum", () => {});
        const parentView = m.u8().at(pending.address);
        const vars = { parentView };
        await fmt.gdb("set $ptr = &$parentView", vars);
        if (vars.ptr.$read() !== pending.address) throw Error("binding lost its address");
        const stale = (view: typeof parentView) => {
            try { view.$read(); } catch (e) { return String(e).includes("previous target"); }
            return false;
        };
        dbg.setForkPolicy("child");
        await fmt.gdb("continue");
        await waitForNativeStop(() => dbg.pid !== parent);
        console.log(dbg.pid !== parent, dbg.resources.thread(dbg.pid).state?.startsWith("t"));
        if (!stale(parentView)) throw Error("parent view survived fork");
        if (!stale(vars.ptr)) throw Error("bound parent pointer survived fork");
        if (beforeFork.listLocationsNow().length || beforeFork.listMatchingThreadIdsNow().length ||
            await beforeFork.waitHit(500)) throw Error("parent probe survived fork");
        beforeFork.remove();
        const beforeExec = dbg.softwareBreakpointOnce("fixture_sum", () => {});
        const childView = m.u8().at(pending.address!);
        await fmt.gdb("continue");
        await waitForNativeStop(() => stale(childView));
        if (!stale(childView)) throw Error("child view survived exec");
        if (beforeExec.listLocationsNow().length || beforeExec.listMatchingThreadIdsNow().length ||
            await beforeExec.waitHit(500)) throw Error("child probe survived exec");
        beforeExec.remove();
        m.cdef("int Sum(int,int);"); const sum = m.Sum;
        const address = (await dbg.requireSymbol("fixture_sum")).address;
        try {
            await sum.at(address, dbg.pid)(7, 12);
            throw Error("scratchpad opt-out lost across fork/exec");
        } catch (error) {
            if (!String(error).includes("prepareScratchPad")) throw error;
        }
        console.log(dbg.resources.thread(dbg.pid).state?.startsWith("t"), pending.address !== null);
        await fmt.gdb("continue");
        console.log(await bound.wait(3000));
        const exit = await dbg.waitExit(3000);
        console.log(exit.kind === "exit" && exit.reason === "code" && exit.code);
    """, [[True, True], [True, True], [True], [23]])
    owned.remove(parent)

    child = launch("dlopen", library)
    check("""
        let calls = 0;
        const bp = dbg.pendingBreakpointOnce("fixture_linked", hit => {
            ++calls;
            console.log(hit.breakpoint.listLocationsNow().length);
        }, {module:"session-test.so"});
        console.log(bp.address === null);
        await fmt.gdb("continue");
        if (!await bp.waitHit(3000)) throw Error("missed pending point");
        const exit = await dbg.waitExit(4000);
        console.log(calls, exit.kind === "exit" && exit.reason === "code" && exit.code);
    """, [[True], [0], [1,24]])
    owned.remove(child)

    child = launch("dlopen", library)
    reply = check(f"const verifyFrameValues = {json.dumps(verify_frame_values)};\n" + """
        const point = dbg.pendingBreakpoint("fixture_linked", null, {module:"session-test.so"});
        console.log(point.address === null);
        let hits = 0;
        point.callback = async hit => {
            const i = ++hits;
            console.log(hit.breakpoint.id === point.id && hit.breakpoint.address === point.address, i);
            if (i === 1) {
                for (const lookup of [dbg.findSymbol, dbg.requireSymbol]) {
                    try {
                        await lookup("duplicate_global");
                        throw Error("expected ambiguous symbol");
                    } catch (error) {
                        if (!String(error).includes("all: true")) throw error;
                    }
                }
                const qualified = await dbg.requireSymbol("session-test.so!duplicate_global");
                if (dbg.memory.readInt32(qualified.address) !== 1) throw Error("wrong qualified symbol");
                const types = (await m.findTypes("LookupFixtureType", {exact:true}));
                let ambiguousType = false;
                try { await m.resolve("LookupFixtureType"); }
                catch (error) { ambiguousType = String(error).includes("module!Namespace::Type"); }
                if (types.length !== 2 || (await m.resolve("session-test.so!LookupFixtureType")).$size !== 4) {
                    throw Error("wrong qualified DWARF type: " + JSON.stringify(types));
                }
                if (!ambiguousType || (await m.findTypes("LookupFixtureType", {exact:true, module:"session-test.so"})).length !== 1) {
                    throw Error("missing module disambiguation for DWARF types");
                }
                await fmt.symbols({pattern:"duplicate_global", all:true});
            }
            if (i === 1 && verifyFrameValues) {
                const globalType = await m.typeOfVar("global_context");
                if ((await m.typeOfVar("input"))?.$size !== 4 || globalType?.$size !== 16) {
                    throw Error("incorrect lookup in the shared-library frame");
                }
                let ambiguous = false;
                try { await m.typeOfVar("duplicate_global"); } catch (e) { ambiguous = String(e).includes("definitions"); }
                if (!ambiguous) throw Error("duplicate global definitions must be diagnosed");
                if (Number((await hit.thread.eval("global_context.type")).value) !== 42) {
                    throw Error("cross-module value lookup");
                }
                // GDB frame selection is scoped to the command batch in a hit.
                const frames = await fmt.gdb("up; p sizeof(library); down");
                if (!frames.split("\\n").includes("8") || (await m.typeOfVar("input"))?.$size !== 4)
                    throw Error("wrong caller or callback frame: " + frames);
            }
        };
        await fmt.gdb("continue");
        const exit = await dbg.waitExit(3000);
        console.log(exit.kind === "exit" && exit.reason === "code" && exit.code, point.address === null);
    """, [[True], [True, 1], [True, 2], [24, True]])
    errors = [row["value"] for row in reply["output"] if row["value"]["kind"] == "callback_error"]
    assert not errors, errors
    candidates = [line for row in reply["output"] if row["value"]["kind"] == "fmt"
                  for line in row["value"]["text"].splitlines() if "  duplicate_global  " in line]
    assert len(candidates) == 2 and {line.split("  ", 2)[2] for line in candidates} == {fixture, library}, reply
    owned.remove(child)


def validate_debug_cases(client, fixtures, owned):
    def launch(case):
        target = client.tool("run", pause=True, path=str(fixtures / case), arg=[])
        pid = target["result"]["pid"]
        owned.add(pid)
        return pid

    def script(source, expected):
        result = client.script(source)
        if len(logs(result)) < len(expected):
            tail = await_state(client, lambda row: not row["running_scripts"])
            result["output"] += tail["output"]
        assert logs(result) == expected, result

    pid = launch("D02")
    reply = client.tool("script_run", result_wait_ms=5000, src="""
        const tid = dbg.pid;
        const tids: number[] = [];
        const done = createCompletion();
        const bp = dbg.softwareBreakpoint("push", hit => {
            tids.push(hit.thread.tid);
            if (tids.length === 4) { hit.breakpoint.remove(); done.complete(); }
        });
        try {
            await fmt.gdb("continue");
            if (!await done.wait(3000)) throw Error("timeout");
            console.log((await dbg.waitExit(1000)).kind, tids.length, tids.every(id => id === tid));
        } finally { bp.remove(); }
    """)
    assert reply["result"]["status"] == "completed", reply
    assert logs(reply) == [["exit", 4, True]], reply
    assert reply["process_output"]["stdout"] == "10 20 30 10\n", reply
    owned.remove(pid)

    pid = launch("D04")
    reply = client.tool("script_run", result_wait_ms=5000, src="""
        await fmt.gdb("continue");
        let output = "";
        for (let attempt = 0; attempt < 4; attempt++) {
            output += (await dbg.process.waitOutput({timeoutMs:500})).stdout;
            if (output.includes("refresh started") && output.includes("reconcile started")) break;
        }
        if (!output.includes("refresh started") || !output.includes("reconcile started")) throw new Error(output);
        const {threads, incomplete} = await dbg.backtraceAll();
        if (incomplete?.some(issue => ["stop","registers"].includes(issue.stage))) {
            throw new Error(dbg.stringify(incomplete));
        }
        if (threads.some(thread => Object.keys(thread.registers).length === 0)) {
            throw new Error("snapshot lost registers");
        }
        const frames = threads.flatMap(thread => thread.frames);
        if (!frames.some(frame => frame.symbol === "refresh") || !frames.some(frame => frame.symbol === "reconcile"))
            throw new Error(dbg.stringify(threads));
        console.log(threads.length);
    """)
    assert reply["result"]["status"] == "completed", reply
    assert logs(reply) == [[3]], reply
    client.script("await dbg.kill();")
    owned.remove(pid)

    for case, symbol, offset, before, after in (("D06", "flags", 0, 5, 2), ("D08", "rows", 16, 101, 0)):
        pid = launch(case)
        script(f"""
            import type {{Value}} from "aidbg";
            const at = (await dbg.requireSymbol("{symbol}")).address + {offset}n;
            const point = dbg.hardwareWatchpointOnce(at, async stop => {{
                if (stop.breakpoint.listLocationsNow().length) throw Error("watch still installed");
                await fmt.gdb("si");
                console.log((stop.before as Value.Scalar<number>).$read(),
                            (stop.after as Value.Scalar<number>).$read(), dbg.memory.readUint32(at));
            }}, {{length:4, access:"write"}});
            await fmt.gdb("continue");
            if (!await point.waitHit(3000)) throw Error("watchpoint missed");
        """, [[before, after, after]])
        assert logs(client.script("console.log((await dbg.waitExit(3000)).kind);")) == [["exit"]]
        owned.remove(pid)

    pid = launch("D09")
    script("""
        const mangled = await dbg.findSymbol("_ZL14schedule_retryv");
        const short = await dbg.findSymbol("schedule_retry");
        const full = await dbg.findSymbol("schedule_retry()");
        console.log(short?.demangledName, short?.address === mangled?.address,
                    full?.address === mangled?.address);
        const one = await dbg.findSymbol("D09!lookup_one::locate(int)");
        const two = await dbg.findSymbol("lookup_two::locate(int)");
        let ambiguous = false;
        try { await dbg.findSymbol("locate"); } catch (error) { ambiguous = String(error).includes("ambiguous"); }
        console.log(one?.demangledName, two?.demangledName, one?.address !== two?.address, ambiguous);
    """, [["schedule_retry()", True, True], ["lookup_one::locate(int)", "lookup_two::locate(int)", True, True]])
    client.script("await dbg.kill();")
    owned.remove(pid)

    pid = launch("D02")
    reply = client.tool("script_run", result_wait_ms=5000, src="""
        const at = (await dbg.requireSymbol("push")).address;
        const done = createCompletion();
        let count = 0;
        const point = dbg.softwareBreakpoint(at, async () => {
        const index = ++count;
        if (index !== 3) return;
        const source = await dbg.addrToLine(at);
        if (!source) throw new Error("missing DWARF source");
        const directory = source.file.slice(0, source.file.lastIndexOf("/"));
        const mapped = dbg.list(at, 1, [{from:directory, to:directory + "/../cases"}]);
        console.log(index, mapped?.originalFile === source.file && mapped?.file !== source.file,
            mapped?.lines.some(row => row.text.includes("static void push")));
        done.complete();
        });
        try {
            await fmt.gdb("continue");
            if (!await done.wait(3000)) throw Error("third hit missed");
        } finally { point.remove(); }
    """)
    assert reply["result"]["status"] == "completed", reply
    assert logs(reply) == [[3, True, True]], reply
    client.script("await dbg.waitExit(3000);")
    owned.remove(pid)

    pid = launch("D10")
    script("""
        const at = (await dbg.requireSymbol("Reader::read")).address;
        const done = createCompletion();
        let count = 0;
        const point = dbg.softwareBreakpoint(at, async hit => {
        const index = ++count;
        if (index === 2) {
            console.log(hit.breakpoint.id === point.id, index);
            done.complete();
            return;
        }
        if (index !== 1) return;
        const thread = hit.thread;
        const frame = (await thread.backtrace(1))[0];
        const match = dbg.symbolAt(frame.lookupPc);
        if (!frame.demangledName?.includes("Reader::read") ||
            frame.symbolMatch?.name !== match?.name || frame.symbolMatch?.match !== match?.match) {
            throw new Error("stack frame and symbolAt disagree");
        }
        if ((await thread.locals()).length !== 0) throw new Error("unreadable locals at entry");
        await thread.nexti(1);
        });
        await fmt.gdb("continue");
        if (!await done.wait(3000)) throw Error("second read missed");
    """, [[True, 2]])
    assert logs(client.script("console.log((await dbg.waitExit(3000)).kind);")) == [["exit"]]
    owned.remove(pid)

    pid = launch("D05")
    script("""
        const done = createCompletion();
        dbg.softwareBreakpoint("blocks_for", async hit => {
        const [callee, caller] = await hit.thread.backtrace(2);
        const listing = dbg.list(caller, 2);
        const raw = await dbg.addrToLine(caller.lookupPc);
        if (!raw || raw.file !== caller.file || raw.line !== caller.line) {
            throw new Error("caller source differs from addrToLine at lookupPc");
        }
        console.log(callee.symbol, caller.symbol, caller.locals?.bytes?.value,
                    listing?.lines.some(row => row.text.includes("blocks_for(bytes)")));
        // Read the same caller PC again before resuming. The scope plan can
        // be reused, but the value must reflect the changed stack slot.
        const slot = caller.locals?.bytes?.address;
        if (slot === undefined || slot === null) throw new Error("missing caller local address");
        if (typeof caller.pc !== "bigint" || typeof caller.line !== "number")
            throw Error("wrong frame projection");
        const buffer = new Uint8Array(6);
        const middle = buffer.subarray(1, 5);
        dbg.memory.readBytesInto(middle, BigInt(slot));
        dbg.memory.writeBytes(BigInt(slot), middle);
        if (buffer[0] || buffer[5]) throw Error("subarray boundary");
        dbg.memory.writeUint32(BigInt(slot), 70001);
        if ((await hit.thread.backtrace(0)).length !== 0) throw Error("unexpected frames");
        const updated = (await hit.thread.backtrace(2))[1].locals?.bytes?.value;
        if (caller.locals?.bytes?.value !== 70000) throw Error("frame changed after capture");
        dbg.memory.writeUint32(BigInt(slot), 70000);
        console.log(updated);
        const controlled = hit.thread;
        let parameter: import("aidbg").Variable["value"] = null;
        for (let i = 0; i < 5; ++i) {
            await controlled.nexti(1);
            parameter = (await controlled.backtrace(1))[0].parameters?.bytes?.value ?? null;
            if (parameter === 4464) break;
        }
        console.log(parameter);
        done.complete();
        });
        await fmt.gdb("continue");
        if (!await done.wait(3000)) throw Error("missing parameter");
    """, [["blocks_for", "main", 70000, True], [70001], [4464]])
    assert logs(client.script("console.log((await dbg.waitExit(3000)).kind);")) == [["exit"]]
    owned.remove(pid)


def validate_stdlib(client, fixture, owned, other_fixture=None):
    pid = client.tool("run", pause=True, path=fixture, arg=[])["result"]["pid"]
    owned.add(pid)
    disas = client.tool("gdb", command="disassemble gdb_signature(int, int), +4")
    assert any("0x" in row["value"].get("text", "") for row in disas["output"]), disas
    reply = client.tool("script_run", result_wait_ms=15000, src=RUN_TO + """
        import type { Value } from "aidbg";
        await runTo("main");
        async function preview(type: string, symbol: string, maxStringLength = 256) {
            const value = (await m.resolve(type)).at((await dbg.requireSymbol(symbol)).address) as Value.Base;
            return value.$format({maxStringLength});
        }
        if (await preview("std::vector<bool>", "stdlib_bits") !== "[true, false, true, false, false, true, false, true, true]") {
            throw Error("bit-packed vector: " + await preview("std::vector<bool>", "stdlib_bits"));
        }
        const object = (await dbg.requireSymbol("stdlib_poly")).address;
        const secondary = dbg.memory.readPointer((await dbg.requireSymbol("stdlib_secondary")).address);
        const dynamic = dbg.rtti(secondary);
        if (secondary === object || dynamic?.object !== object || dynamic.typeName !== "app::Derived" ||
            dynamic.offsetToTop !== object - secondary || dbg.rtti(object)?.offsetToTop !== 0n)
            throw Error(dbg.stringify(dynamic));
        const ordered = await preview("std::map<int, int>", "stdlib_map");
        const unordered = await preview("std::unordered_map<int, int>", "stdlib_hash");
        if (!ordered.includes("second: 30") || !ordered.includes("second: 10")) throw Error(ordered);
        if (!unordered.includes("second: 70") || !unordered.includes("second: 90")) throw Error(unordered);
        if (ordered.indexOf("first: 1") > ordered.indexOf("first: 3")) throw Error(ordered);
        for (const [sig, symbol, expected] of [
            ["set<int>", "set", "[5, 11, 13]"], ["list<int>", "list", "[4, 8, 16]"],
            ["forward_list<int>", "forward", "[1, 2, 3]"],
            ["deque<int>", "deque", "[1022, 1023, 1024, 1025, 1026, 1027, 1028, 1029]"],
            ["set<int>", "empty_set", "[]"], ["list<int>", "empty_list", "[]"],
            ["forward_list<int>", "empty_forward", "[]"], ["deque<int>", "empty_deque", "[]"],
            ["optional<int>", "optional", "optional(17)"], ["optional<int>", "none", "nullopt"],
            ["variant<int, long>", "variant", "variant[1](31)"], ["tuple<int, long>", "tuple", "(7, 9)"],
        ]) {
            const result = await preview("std::"+sig, "stdlib_"+symbol);
            if (result !== expected) throw Error(sig + ": " + result);
        }
        const hashSet = await preview("std::unordered_set<int>", "stdlib_hash_set");
        if (!["[7, 19]", "[19, 7]"].includes(hashSet)) throw Error(hashSet);
        const deque = m.fromDwarf("std::deque<int>").at((await dbg.requireSymbol("stdlib_deque")).address) as Value.Base;
        if (deque.$format({maxElements:2}) !== "[1022, 1023, … 6 more elements]") throw Error("deque truncation");
        const unique = await preview("std::unique_ptr<int>", "stdlib_unique");
        const shared = await preview("std::shared_ptr<int>", "stdlib_shared");
        const weak = await preview("std::weak_ptr<int>", "stdlib_weak");
        if (!unique.endsWith(" -> 44)") || !shared.endsWith(" -> 55)") || !/^weak_ptr[(]0x[0-9a-f]+[)]$/.test(weak))
            throw Error([unique,shared,weak].join(", "));
        if (await preview("std::wstring","stdlib_wide") !== '"wide"' ||
            await preview("std::u16string_view","stdlib_utf16") !== '"读🙂"' ||
            await preview("std::u16string_view","stdlib_utf16",2) !== '"读" … (truncated)' ||
            await preview("std::u32string","stdlib_utf32") !== '"🙂"') throw Error("wide and UTF previews");
        console.log(await preview("std::string", "stdlib_text"));
        console.log(await preview("std::string", "stdlib_long", 4));
        console.log(await preview("std::string_view", "stdlib_view"));
        console.log(await preview("std::array<int, 3>", "stdlib_array"));
        const vector = await preview("std::vector<app::MyType>", "stdlib_vector");
        const custom = await preview("std::vector<app::MyType, app::Allocator<app::MyType>>", "stdlib_custom");
        console.log(vector.includes("value: 1") && vector.includes("value: 2"),
                    custom.includes("value: 6") && custom.includes("value: 7"),
                    m.fromDwarf("app::MyType").$size === 4,
                    m.fromDwarf("std::vector<app::MyType>") !==
                        m.fromDwarf("std::vector<app::MyType, app::Allocator<app::MyType>>"));
    """)
    # A cold DWARF scan on small ARM boards can span several MCP wait windows.
    # Keep the whole script transcript and a finite deadline for stuck scripts.
    output = list(reply["output"])
    deadline = time.monotonic() + 120
    while reply["result"]["status"] == "wait_timeout" and time.monotonic() < deadline:
        reply = client.tool("script_wait", script_id=reply["result"]["script_id"], result_wait_ms=10000)
        output.extend(reply["output"])
    reply["output"] = output
    assert reply["result"]["status"] == "completed", reply
    assert logs(reply) == [['"hello"'], ['"xxxx" … (truncated)'], ['"world"'], ['[3, 4, 5]'],
                           [True, True, True, True]], reply
    # Capture test-oracle offsets while symbols exist. Only the harness gets these
    # addresses. The stripped RTTI lookup receives just a subobject address.
    oracle = client.tool("script_run", result_wait_ms=10000, src="""
        const values = [];
        for (const symbol of ["main","stdlib_poly","stdlib_secondary"]) {
            const row = await dbg.requireSymbol(symbol);
            values.push(String(m.storageLocation(row.address).offset));
        }
        console.log(values);
    """)
    assert oracle["result"]["status"] == "completed", oracle
    offsets = logs(oracle)[0][0]
    if other_fixture is not None:
        ambiguity = client.tool("script_run", result_wait_ms=5000, src=f"""
            await dbg.attachDwarf({json.dumps(other_fixture)}, 0n);
            try {{
                await m.resolve("std::vector<app::MyType>");
            }} catch (error) {{
                console.log(String(error).includes("ambiguous DWARF type"));
            }}
        """)
        assert logs(ambiguity) == [[True]], ambiguity
    client.script("await dbg.kill();")
    owned.remove(pid)

    with tempfile.TemporaryDirectory(prefix="aidbg-stripped-rtti-") as directory:
        derived = Path(directory) / "fixture"
        subprocess.run(["objcopy","--strip-all",fixture,derived],check=True)
        sections = subprocess.check_output(["readelf","-SW",derived])
        assert b".symtab" not in sections and b".debug_info" not in sections
        pid = client.tool("run",pause=True,path=str(derived),arg=[])["result"]["pid"]
        owned.add(pid)
        probe = client.tool("script_run",result_wait_ms=12000,src=RUN_TO + f"""
            const base = dbg.mappings().find(map=>map.offset === 0n && map.name === {json.dumps(str(derived))})!.start;
            const [entry,object,slot] = {json.dumps(offsets)}.map(s=>base+BigInt(s));
            await runTo(entry);
            const secondary = dbg.memory.readPointer(slot);
            const primaryInfo = dbg.rtti(object,{{allowStripped:true}});
            const info = dbg.rtti(secondary,{{allowStripped:true}});
            if (dbg.rtti(secondary) !== null || secondary === object || primaryInfo?.typeName !== "app::Derived" ||
                info?.typeName !== "app::Derived" || info.vtable !== null || info.object !== object ||
                info.offsetToTop !== object-secondary || primaryInfo.typeInfo !== info.typeInfo ||
                dbg.rtti(slot,{{allowStripped:true}}) !== null)
                throw Error(dbg.stringify({{primaryInfo,info}}));
            console.log(info.typeName);
        """)
        assert logs(probe) == [["app::Derived"]],probe
        client.script("await dbg.kill();")
        owned.remove(pid)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client")
    parser.add_argument("server")
    parser.add_argument("fixtures", nargs="*")
    parser.add_argument("--sparse-elf-only", action="store_true",
                        help="Run the sparse core and ELF regressions without launching a debuggee")
    parser.add_argument("--object")
    parser.add_argument("--lease", action="store_true")
    parser.add_argument("--known-issues", action="store_true",
                        help="Run only the disassembly, script diagnostics, and pending breakpoint regressions")
    parser.add_argument("--cases", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--stripped")
    parser.add_argument("--debug-image")
    parser.add_argument("--cpp-types", action="append", default=[],
                        help="C++ standard-library fixture built from tests/session_stdlib.cc (repeatable)")
    args = parser.parse_args()
    if not args.fixtures and not args.sparse_elf_only:
        parser.error("at least one fixture is required")
    client_exe, server_exe = map(os.path.abspath, (args.client, args.server))
    fixtures = list(map(os.path.abspath, args.fixtures))
    object_file = os.path.abspath(args.object) if args.object else None
    if args.known_issues and args.sparse_elf_only:
        parser.error("--known-issues and --sparse-elf-only are mutually exclusive")
    if args.known_issues and not args.library:
        parser.error("--known-issues requires --library")
    with tempfile.TemporaryDirectory(prefix="aidbg-session-") as tmp:
        directory = Path(tmp)
        socket = str(directory / "server #?.sock")
        with subprocess.Popen([server_exe, "--socket", socket, "--listen", "127.0.0.1:0", "--state-dir", tmp], stderr=subprocess.PIPE) as server:
            owned = set()
            client = None
            try:
                wait_for_socket(server, socket)
                token = "integration-session-" + os.urandom(16).hex()
                client = Client(client_exe, socket, token, web=True)
                address = server.stderr.readline().decode().strip().removeprefix("Listening on ")
                tcp = Client.__new__(Client)
                tcp.initialize(client_exe, socket)
                try:
                    connected = tcp.rpc("tools/call", name="connect", arguments=dict(endpoint="http://" + address, session=token, new_session=False, output_format="structured"))["structuredContent"]
                    assert connected["resumed"] and connected["session"] == token
                    assert tcp.tool("status")["server_version"] == client.tool("status")["server_version"]
                finally:
                    tcp.close()
                if args.known_issues:
                    validate_known_issues(client, fixtures[0], owned, directory)
                    validate_process_lifecycle(client, fixtures[0], os.path.abspath(args.library), owned,
                                               verify_frame_values=False)
                    print("MCP known-issues regressions passed")
                    return
                if args.sparse_elf_only:
                    validate_sparse_elf(client, directory)
                    print("MCP sparse ELF regressions passed")
                    return
                mock_core = directory / "transport.core"
                mock_core.write_bytes(elf_header(4, 0))
                with TransportMock(directory / "transport.sock", socket) as mock:
                    validate_transport_recovery(Client, mock, socket, client_exe, mock_core)
                sparse_client = Client(client_exe, socket, token + "-sparse", web=True)
                try:
                    validate_sparse_elf(sparse_client, directory)
                finally:
                    sparse_client.close()
                symbols_client = Client(client_exe, socket, token + "-declarations")
                try:
                    validate_c_declarations(symbols_client, fixtures[0], directory, owned)
                finally:
                    symbols_client.close()
                validate_simultaneous_stops(client_exe, socket, fixtures[0], server.pid, directory, owned)
                validate_text_output(client, fixtures[0], owned)
                validate_tool_diagnostics(client, fixtures[0], owned)
                validate_live_elf(client, fixtures[0], owned)
                validate_types_and_input(client)
                validate_quick_start(client, fixtures[0], owned)
                validate_once(client, fixtures[0], owned)
                validate_native_gdb(client, fixtures[0], owned)
                validate_presentation(client, fixtures[0], owned)
                validate_deferred_snapshot(client, fixtures[0], owned)
                validate_session_extensions(client, fixtures[0], owned)
                validate_inline_frames(client, fixtures[0], owned)
                for fixture in fixtures:
                    validate_spec03(client, fixture, owned)
                if args.stripped and args.debug_image:
                    validate_automatic_dwarf(client, (fixtures[0], os.path.abspath(args.stripped)),
                                             os.path.abspath(args.debug_image), directory, owned)
                    validate_stripped_cfi(client, os.path.abspath(args.stripped), os.path.abspath(args.debug_image), owned)
                    validate_variable_query_budget(client, os.path.abspath(args.stripped), directory, owned)
                validate_event_queue(client, fixtures[0], owned)
                validate_saturated_exit(client, fixtures[0], owned)
                validate_bound_gdb(client, fixtures[0], owned)
                validate_selected_gdb(client, fixtures[0], owned)
                validate_syscall_steps(client, fixtures[0], owned)
                validate_next_call(client, fixtures[0], owned)
                validate_stepping(client, fixtures[0], owned)
                validate_parallel_steps(client, fixtures[0], owned)
                validate_tail_frames(client, directory, owned)
                validate_pause_scopes(client, fixtures[0], owned)
                validate_callback_filtering(client, fixtures[0], owned)
                validate_start_options(client, fixtures[0], owned)
                validate_signal_policy(client, fixtures[0], owned)
                validate_fault_and_kill(client, fixtures[0], owned)
                validate_known_issues(client, fixtures[0], owned, directory)
                if args.cases:
                    validate_debug_cases(client, args.cases.resolve(), owned)
                if args.library:
                    validate_storage_rules(client, fixtures[0], os.path.abspath(args.library), directory, owned)
                    validate_process_lifecycle(client, fixtures[0], os.path.abspath(args.library), owned)
                for fixture in fixtures:
                    validate_debugging(client, fixture, directory, object_file, owned)
                    print("validated", Path(fixture).name, flush=True)
                previous_cpp = None
                for fixture in args.cpp_types:
                    validate_stdlib(client, os.path.abspath(fixture), owned, previous_cpp)
                    print("validated", Path(fixture).name, flush=True)
                    previous_cpp = os.path.abspath(fixture)
                validate_attach(client, fixtures[0], client_exe, socket, token, args.lease)
            finally:
                if client is not None:
                    client.close()
                server.terminate()
                for pid in owned:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                try:
                    _, stderr = server.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    _, stderr = server.communicate()
                if server.returncode or stderr:
                    print(stderr.decode())
                    assert server.returncode == 0, server.returncode
    print("MCP session integration passed")


if __name__ == "__main__":
    main()
