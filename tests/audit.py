"""Exercise real MCP frames, script source maps and asynchronous engine events."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from server_fixture import wait_for_socket
from session import Client, logs


def hot_probe(c, fixture):
    # Reproduce the model's mistaken local flag. The callback returns early,
    # but the debugger still traps on every call after the script has ended.
    c.tool("run", path=str(fixture), arg=["hot-probe"])
    c.script("""
        let removed = false;
        dbg.softwareBreakpoint("remove_site", () => {
            if (removed) return;
            removed = true;
        });
        await fmt.gdb("continue");
    """)
    c.script('dbg.memory.writeUint32((await dbg.requireSymbol("remove_go")).address, 1);')
    deadline = time.monotonic() + 5
    while True:
        text = c.rpc("tools/call", name="status", arguments={})["content"][0]["text"]
        if "96 hits across 1 thread" in text:
            break
        assert time.monotonic() < deadline, text[:1000]
        time.sleep(.03)
    assert text.count("reported: breakpoint") == 1 and "truncated" not in text, text
    answer = c.rpc("tools/call", name="gdb", arguments={"command":"clear remove_site; info breakpoints"})
    result = answer["content"][0]["text"]
    assert "Target:" in result and " enabled " not in result and "truncated" not in result, result
    reply = c.script("""
        dbg.memory.writeUint32((await dbg.requireSymbol("remove_go")).address, 2);
        const exit=await dbg.waitExit(3000);
        console.log(exit.kind==="exit" && exit.reason==="code" && exit.code);
    """,result_wait_ms=4000)
    assert logs(reply)==[[0]], reply


def check_live_queries(c, fixture, root):
    counts = {}
    with subprocess.Popen([fixture, "attach-heartbeat"], stdout=subprocess.PIPE) as app:
        try:
            assert app.stdout.readline() == b"ready\n"
            c.tool("attach", pid=app.pid)
            addr = int(logs(c.script('console.log((await dbg.requireSymbol("signal_beat")).address);'))[0][0])

            def assert_progress():
                reply = c.script(f"""
                    const a = {addr}n;
                    const before = dbg.memory.readUint32(a);
                    for (let i=0; i<20 && dbg.memory.readUint32(a)===before; ++i) await sleep(10);
                    console.log(dbg.memory.readUint32(a) !== before);
                """)
                assert logs(reply) == [[True]] and not reply["paused_threads"] and not reply["signals"], reply

            assert_progress()
            # Client waits may expire. The target runs at native speed, other
            # threads keep working, and the caller retains its pause budget.
            start = time.monotonic()
            pending = c.script("""
                let hits = 0;
                const bp = dbg.softwareBreakpointOnce("fixture_delayed_call", () => { hits++; });
                await dbg.thread(dbg.pid).withPauseThis(async t => {
                    const row = await t.evalAllowTargetCalls("fixture_delayed_call(3000)");
                    if (hits !== 1) throw Error("missing or repeated nested callback");
                    console.log(row.text, Object.keys(await t.readRegisters()).length > 0);
                });
            """, result_wait_ms=200)
            assert pending["result"]["status"] == "wait_timeout", pending
            status = c.tool("status")
            assert "fixture_delayed_call" in str(status["result"]), status
            assert_progress()
            conflict = c.script("""
                try { await dbg.thread(dbg.pid).evalAllowTargetCalls("fixture_sum(1,2)"); }
                catch(e) { console.log(String(e).includes("in progress")); }
                try { await dbg.detach(); } catch(e) { console.log(String(e).includes("in progress")); }
            """)
            assert logs(conflict) == [[True],[True]], conflict
            done = c.tool("script_wait", script_id=pending["result"]["script_id"], result_wait_ms=5000)
            assert logs(done) == [["42",True]] and not done["paused_threads"], done
            assert time.monotonic()-start >= 3
            assert_progress()
            typed = c.script("""
                const t = dbg.thread(dbg.pid);
                m.cdef("int Delayed(int);"); const fn = m.Delayed;
                const addr = (await dbg.requireSymbol("fixture_delayed_call")).address;
                console.log((await fn.at(addr,t.tid)(900)).$read());
            """, result_wait_ms=3000)
            assert logs(typed) == [[42]] and not typed["paused_threads"], typed
            assert_progress()
            # Neither charge the sleep nor reset the spent part of the 750 ms scope.
            budget = c.tool("script_run", src="""
                await dbg.thread(dbg.pid).withPauseThis(async t => {
                    const before = Date.now();
                    while (Date.now()-before < 400) {}
                    console.log((await t.evalAllowTargetCalls("fixture_delayed_call(900)")).text);
                    const after = Date.now();
                    while (Date.now()-after < 450) {}
                    console.log("budget reset");
                });
            """, result_wait_ms=4000, error=True)
            assert logs(budget) == [["42"]] and "PAUSE_TIMEOUT" in str(budget["output"]), budget
            assert not budget["paused_threads"], budget
            assert_progress()
            # Both orders must reject the second operation before exposing
            # a paused input handler to MCP. The sibling must always progress.
            question = 't.dangerHoldThreadAndAsk("I understand this thread will remain paused while I think",{},500)'
            for step in ("t.stepi()", 't.fmt.gdb("si")'):
                for first, second, expected in ((step, question, "pending step"), (question, step, "waiting for input")):
                    response = c.script("""
                        await dbg.thread(dbg.pid).withPauseThis(async t => {
                            try { await Promise.all([%s, %s]); }
                            catch(e) { console.log(String(e)); }
                        });
                    """ % (first, second), result_wait_ms=2000)
                    assert not response["waiting_inputs"] and not response["paused_threads"], response
                    assert expected in logs(response)[0][0], response
                    counts[c.counter] = ("step/ask exclusion", 1)
                    assert_progress()
            for script in (False, True):
                for cmd in ("set scheduler-locking replay", "continue", "set scheduler-locking off"):
                    result = c.script(f'await fmt.gdb("{cmd}");') if script else c.tool("gdb", command=cmd)
                    assert not result["paused_threads"], result
                    assert_progress()

            c.script("""
                const t = dbg.thread(dbg.pid);
                let calls = 0;
                const obj = {get k() { ++calls; return 5; }, toJSON() { ++calls; return "bad"; }};
                const v = m.u32().at(1n);
                const proxy = new Proxy({}, {ownKeys() { ++calls; return []; }});
                console.log(t, dbg.threads(), obj, v, proxy);
                fmt.print(proxy);
                fmt.print(obj, t, v);
                fmt.diff(obj, {k:1});
                console.log(dbg.stringify({t,obj,v}), JSON.stringify(t));
                if (calls) throw Error("display invoked user code");
            """)
            counts[c.counter] = ("display", 0)
            c.script("""
                const t = await dbg.thread(dbg.pid).withPauseThis(t => t);
                console.log(t, JSON.stringify(t), dbg.stringify(t));
                fmt.print(t);
            """)
            counts[c.counter] = ("expired thread", 1)
            for label, expression in (
                ("running backtrace", "(await dbg.thread(dbg.pid).backtrace(3)).length > 0"),
                ("running variable type", "(await m.typeOfVar('signal_beat'))?.$size === 4"),
            ):
                result = c.script(f"console.log({expression});")
                assert logs(result) == [[True]] and not result["paused_threads"], result
                counts[c.counter] = (label, 1)
                assert_progress()
            global_read = c.script("""
                let fired = false;
                setTimeout(() => { fired = true; }, 0);
                const p = await m.globalVar("packet");
                console.log(fired, p.length.$read());
            """)
            assert logs(global_read) == [[True,3]] and not global_read["paused_threads"], global_read
            counts[c.counter] = ("globalVar", 0)
            local_read = c.script("""
                let fired = false;
                setTimeout(() => { fired = true; }, 0);
                try { await dbg.thread(dbg.pid).localVar("packet"); }
                catch { console.log(fired); }
            """)
            assert logs(local_read) == [[True]] and not local_read["paused_threads"], local_read
            counts[c.counter] = ("failed localVar", 1)
            assert_progress()
            for method in ("readRegisters", "readFullRegisters"):
                c.script(f"""
                    const r = await dbg.thread(dbg.pid).{method}();
                    if (!Object.keys(r).length) throw Error("empty register set");
                    console.log(r, Object.values(r).length, dbg.stringify(r).length);
                """)
                counts[c.counter] = (method, 1)
            for cmd, expected in (("p 42; p 6*7", 0), ("p $pc; p $pc", 1),
                                  ("p $pc; x/1xb $pc", 1),
                                  ("info registers; info registers", 1)):
                reply = c.tool("gdb", command=cmd)
                assert not reply["paused_threads"], reply
                counts[c.counter] = (cmd, expected)
            failed = c.tool("gdb", command="p $pc; p *(int *)1", error=True)
            assert not failed["paused_threads"] and (failed["error"] or "Error:" in str(failed["output"])), failed
            counts[c.counter] = ("failed read batch", 1)
            assert_progress()
            for danger in ("true", "false"):
                result = c.script("""
                    const s = await dbg.snapshot({threadLimit:1,frameLimit:1,dangerResolveSymbolsWhilePaused:%s});
                    console.log(s.consistency, s.threadCount, s.threads.length, s.threadsOmitted);
                """ % danger, result_wait_ms=5000)
                assert logs(result) == [["best-effort",2,1,1]], result
                counts[c.counter] = ("limited snapshot", 1)
            # Every continuation must retain the submitting call, even after
            # another worker wakes the session. Stack copies cannot evict raw.
            result = c.script("""
                const t = dbg.thread(dbg.pid);
                const raw = await dbg.snapshot({tid:t.tid, frameLimit:1});
                await t.backtrace(2);
                try { await t.locals(); } catch (_) {}
                const resolved = await dbg.snapshotSymbols(raw.snapshotId);
                console.log(resolved.snapshotId === raw.snapshotId && resolved.timestamp === raw.timestamp);
            """, result_wait_ms=5000)
            assert logs(result) == [[True]] and not result["paused_threads"], result
            counts[c.counter] = ("snapshot and independent stack queries", 3)
            result = c.script("""
                const t = dbg.thread(dbg.pid);
                const samples = [];
                for (let i=0; i<17; ++i) samples.push(t.backtrace(1));
                console.log((await Promise.all(samples)).length);
            """, result_wait_ms=5000)
            assert logs(result) == [[17]] and not result["paused_threads"], result
            counts[c.counter] = ("queued backtraces", 17)
            assert_progress()
            c.script("""
                const points: import("aidbg").Breakpoint[] = [];
                try {
                    for (let i=0; i<32; i++) {
                        try { points.push(dbg.hardwareWatchpoint("watched",null,{length:4,access:"write"})); }
                        catch (e) { if (!String(e).includes("slots exhausted")) throw e; break; }
                    }
                    if (!points.length || points.length === 32) throw Error("no hardware slot limit");
                } finally { for (const p of points) p.remove(); }
                const once = dbg.hardwareWatchpointOnce("watched",()=>{}, {length:4,access:"write"});
                if (await once.waitHit(10)) throw Error("unexpected watchpoint");
            """)
            assert_progress()
            def planned(command, memory, vectors=(), pauses=0):
                result = c.tool("gdb", command=command)
                assert not result["paused_threads"], result
                counts[c.counter] = (command, pauses, memory, list(vectors))
                return [r["value"]["text"] for r in result["output"] if r["value"]["kind"] == "fmt"]

            assert planned("p sizeof($pc); p 0 && $pc", []) == ["8", "0"]
            assert planned("whatis global_context.length; ptype global_context.length", [])
            missing = c.tool("gdb", command="p missing_local", error=True)
            assert "localVar" in str(missing) and not missing["paused_threads"], missing
            counts[c.counter] = ("missing global", 0, [], [])
            fields = planned("p global_context.type; p global_context.length; p global_context.data", [16])
            assert len(fields) == 3 and fields[:2] == ["42", "2"], fields
            assert planned("p $$2; p $$2", [], pauses=0) == ["42", "2"]
            assert planned("p global_context.type; p global_context.data", [4,8], [2]) == [fields[0],fields[2]]
            assert planned('printf "%u %p",global_context.type,global_context.data', [4,8], [2])[0].startswith("42 ")
            assert planned('printf "%u %u",watched,watched', [4,4], [2]) == ["33 33"]
            assert planned("p packet.node->value + packet.node->next->value", [8,8,4,8,4], [2,2]) == ["41"]
            assert planned("p 0 && *(int *)1", [], pauses=0) == ["0"]
            assert planned("p packet.tail[0]@3", [6]) == ["{4, 9, 15}"]
            held = c.script("""
                await dbg.thread(dbg.pid).withPauseThis(async t => {
                    await t.fmt.gdb("p global_context.type; p global_context.length");
                    const regs = await t.readRegisters();
                    console.log(Object.keys(regs).length > 0);
                });
            """)
            assert logs(held) == [[True]] and not held["paused_threads"], held
            counts[c.counter] = ("caller-owned stop", 1, [8], [])
            failed = c.tool("gdb", command="p global_context.type; p global_context.missing", error=True)
            assert not failed["paused_threads"] and "missing" in str(failed), failed
            counts[c.counter] = ("failed field lookup", 0, [4], [])
            assert planned("p $", [], pauses=0) == ["42"]
            for expr, memory in (("h.$format()", [16]), ("h.$format({maxFields:2})", [8]),
                                 ("h.$toJS()", [16]), ("h.$toJS().type", [16]), ("h.$toJson()", [16]),
                                 ('m.fromDwarf("Header").at(base).$toJS().type', [16]),
                                 ("m.array(H,1).at(base).$format()", [16]),
                                 ("m.array(m.Record,2).at(base).$format()", [16]),
                                 ("m.array(m.Record,2).at(base).$toJson()", [16]),
                                 ("h.type.$read(), h.length.$read(), h.data.$read()", [4,4,8])):
                result = c.script("""
                    m.cdef("struct Record {unsigned a,b;}; struct H {unsigned type,length; void *data;};"); const H=m.H;
                    const base=(await dbg.requireSymbol("global_context")).address;
                    const h=H.at(base);
                    console.log(%s);
                """ % expr)
                assert "42" in str(logs(result)) and not result["paused_threads"], result
                if expr.endswith("$toJS().type"):
                    assert logs(result) == [[42]], result
                counts[c.counter] = (expr, 0, memory, [])
            assert_progress()
            dump = root / "live.core"
            for repeated in (False, True):
                result = c.script("""
                    let failed = false;
                    try { await dbg.coredump(%s, "minimal"); } catch { failed = true; }
                    console.log(failed);
                """ % json.dumps(str(dump)), result_wait_ms=5000)
                assert logs(result) == [[repeated]] and dump.stat().st_size, result
                assert_progress()
            c.script("await dbg.detach();")
        finally:
            app.kill()
    return counts


def verify_live_queries(data, counts):
    calls = {d["rpc_id"]: d["call"] for d in data("dispatch")}
    for rpc, (label, expected, *plan) in counts.items():
        events = [e for e in data("engine") if e.get("call") == calls[rpc]]
        threads = [e for e in events if e["event"] == "thread"]
        for state in ("requested", "resumed"):
            actual = [e for e in threads if e["state"] == state]
            assert len(actual) == expected, (label, state, threads)
        if plan:
            reads = [e["length"] for e in events if e["event"] == "memory"]
            vectors = [e["ranges"] for e in events if e["event"] == "read_vector"]
            assert [reads, vectors] == plan, (label, reads, vectors, plan)
        if label == "display":
            assert not any(e["event"] == "memory" for e in events), events
        if label.startswith("read"):
            assert sum(e.get("name") == "registers" for e in events) == 1, events
    print("Verified live query pauses, hardware slot exhaustion, dump cleanup and scheduler heartbeat")


def check(bins, fixture):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "case.jsonl"
        socket = root / "audit.sock"
        token = os.urandom(24).hex()
        server = subprocess.Popen([bins/"aidbg-server", "--socket", socket, "--state-dir", root])
        try:
            wait_for_socket(server, socket)
            c = Client.__new__(Client)
            c.process = subprocess.Popen([bins/"aidbg", "mcp", "--audit-log", path],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            c.counter = 0
            try:
                c.rpc("initialize", protocolVersion="2024-11-05", capabilities={}, clientInfo={"name":"audit","version":"1"})
                c.write({"jsonrpc":"2.0","method":"notifications/initialized"})
                tools = c.rpc("tools/list")
                help_text = c.rpc("tools/call", name="docs", arguments={})["content"][0]["text"]
                c.rpc("tools/call", name="connect", arguments={"socket":str(socket),"session":token,"new_session":True})
                command = "printf shell-out; printf shell-err >&2; exit 7"
                shell = c.tool("shell", command=command)["result"]
                assert shell["exit_code"] == 7
                pid = c.tool("run", path=str(fixture), arg=["child"])["result"]["pid"]
                c.script("dbg.unknown();", invalid=True)
                file = root / "probe.ts"
                file.write_text('''for (let i=0; i<3; i++) {
    dbg.onSignal("SIGUSR1", hit => hit.setDecisionForCallbackEnd("deliverAndResume"));
}
dbg.onSignal("SIGUSR1", null);
dbg.onSignal("SIGUSR1", null);
JSON.stringify([1n,2n]);
await Promise.resolve();
JSON.stringify(3n);
''')
                for i,origin in enumerate(("client","client","server")):
                    result = c.tool("script_run", **{origin:str(file)})
                    feedback = [r["value"] for r in result["output"] if r["value"]["kind"]=="action"]
                    assert [r["line"] for r in feedback] == ([2,4,5,6] if i!=1 else [6]), feedback
                    assert feedback[-1]["action"] == "jsonBigInt", feedback
                # A second script evicts QuickJS's last-caller cache while the first awaits input.
                answer = c.script('JSON.stringify(1n); await dbg.ask({ok:true},3000); JSON.stringify(2n);')
                assert answer["result"]["status"] == "waiting_input", answer
                assert [r["value"]["action"] for r in answer["output"] if r["value"]["kind"]=="action"] == ["jsonBigInt"]
                other = c.script('JSON.stringify(3n);')
                assert any(r["value"].get("action")=="jsonBigInt" for r in other["output"]), other
                resumed = c.tool("reply_to_ask", handler=answer["waiting_inputs"][0]["handler"],data="yes")
                assert not any(r["value"]["kind"]=="action" for r in resumed["output"]), resumed
                c.script('await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(1));')
                dangerous = c.script('await dbg.snapshot({dangerResolveSymbolsWhilePaused:true});')
                assert any(row["value"].get("action")=="symbols" for row in dangerous["output"]), dangerous
                sample = c.script('const p = (await dbg.requireSymbol("fixture_stop")).address; console.log(dbg.memory.readUint8(p));')
                assert not any(row["value"]["kind"]=="action" for row in sample["output"]), sample
                script = '''const done = createCompletion();
const bp = dbg.softwareBreakpoint("fixture_stop", async hit => {
    console.log(hit.thread.tid);
    console.log(JSON.stringify((await hit.thread.backtrace(1))[0]));
    done.complete();
});
try {
    await fmt.gdb("continue");
    if (!await done.wait(2000)) throw Error("timeout");
} finally { bp.remove(); }
await dbg.waitExit(2000);'''
                hit = c.script(script,result_wait_ms=0)
                time.sleep(.55)
                # The independent reader collects asynchronous events before another tool call.
                deadline = time.monotonic() + 3
                while '"event":"callback"' not in path.read_text():
                    assert time.monotonic() < deadline, path.read_text()[-1200:]
                    time.sleep(.05)
                tail = c.tool("script_wait",script_id=hit["result"]["script_id"],result_wait_ms=3000)
                assert [pid] in logs(hit)+logs(tail), (hit,tail)
                frame = json.loads((logs(hit)+logs(tail))[-1][0])
                assert frame["pc"].isdecimal() and frame["symbol"]=="fixture_stop", frame
                c.tool("run",path=str(fixture),arg=["remove-race"])
                race=c.script("""
                    const go=(await dbg.requireSymbol("remove_go")).address;
                    const ready=(await dbg.requireSymbol("remove_ready")).address;
                    let calls=0;
                    dbg.softwareBreakpoint("remove_site",hit=>{
                        ++calls;
                        dbg.memory.writeUint32(go,1);
                        const start=Date.now();
                        while (dbg.memory.readUint32(ready)<6 && Date.now()-start<100) {}
                        const deadline=Date.now()+8;
                        while (Date.now()<deadline) {}
                        hit.breakpoint.remove();
                    });
                    await fmt.gdb("continue");
                    const exit=await dbg.waitExit(3500);
                    console.log(calls, exit.kind==="exit" && exit.reason==="code" && exit.code);
                """,result_wait_ms=5000)
                assert logs(race)==[[1,0]],race
                batches = {}
                for scoped in (True, False):
                    pid = c.tool("run",path=str(fixture),arg=["hardware-batches"])["result"]["pid"]
                    batches[pid] = scoped
                    reply = c.script("""
                        const waiting = (await dbg.requireSymbol("remove_waiting")).address;
                        const start = (await dbg.requireSymbol("remove_ready")).address;
                        await fmt.gdb("continue");
                        const limit = Date.now()+2000;
                        while (dbg.memory.readUint32(waiting) !== 6 && Date.now()<limit) await sleep(2);
                        if (dbg.memory.readUint32(waiting) !== 6) throw Error("workers missing");
                        let hits=0;
                        const bp=dbg.hardwareBreakpointOnce("remove_site", hit => {
                            ++hits;
                            console.log(hit.thread.tid);
                        }%s);
                        dbg.memory.writeUint32(start, 1);
                        const exit=await dbg.waitExit(3000);
                        console.log(hits, exit.kind==="exit" && exit.reason==="code" && exit.code);
                    """ % (", { tid: %d }" % pid if scoped else ""), result_wait_ms=6000)
                    assert logs(reply)==[[pid],[1,0]] and not reply["paused_threads"],reply
                hot_probe(c, fixture)
                # Four live workers wait for this return. A failure after the
                # await must be visible even though the outer script succeeds.
                for full in (False,True):
                    c.tool("run",path=str(fixture),arg=["step-parallel"])
                    reply=c.script("""
                        const slots=[];
                        if (%s) {
                            const base=(await dbg.requireSymbol("main")).address;
                            for (let i=0;i<=32;i++) {
                                try { slots.push(dbg.hardwareBreakpoint(base+BigInt(1024+i*4))); }
                                catch (e) { if (!String(e).includes("slots exhausted")) throw e; break; }
                            }
                        }
                        dbg.softwareBreakpoint("parallel_bystander", async hit=>{
                            hit.breakpoint.remove();
                            await hit.thread.finish();
                            for (const p of slots) p.remove();
                            throw Error("audit failure after finish");
                        });
                        await fmt.gdb("continue");
                        await dbg.waitExit(3000);
                    """ % str(full).lower(),result_wait_ms=5000)
                    assert reply["result"]["status"]=="completed",reply
                counts = check_live_queries(c, fixture, root)
                result = c.rpc("tools/call",name="script_run",arguments={"src":'console.log("x".repeat(50000));'})
                assert "truncated" in result["content"][0]["text"]
                invalid = c.rpc("tools/call",name="script_run",arguments={"src":"", "run":{}})
                assert invalid["isError"]
            finally:
                c.close()
        finally:
            server.terminate()
            server.wait(timeout=8)
        text=path.read_text()
        assert token not in text
        assert not path.stat().st_mode & 0o077
        rows=[json.loads(line) for line in text.splitlines()]
        assert rows[0]["kind"]=="start" and rows[-1]["kind"]=="end"
        assert not [r for r in rows if r["kind"]=="gap"]
        def data(kind):
            return [r["data"] for r in rows if r["kind"]==kind]
        assert any(command in json.dumps(r) for r in data("mcp_in"))
        assert any(r.get("result", {}).get("structuredContent", {}).get("result") == shell for r in data("mcp_out"))
        sources = data("source")
        checks = data("check")
        assert sum(r["src"] == file.read_text() for r in sources) == 3
        assert [(r["script"], r["call"]) for r in sources] == [(r["script"], r["call"]) for r in checks]
        bad = next(r for r in sources if r["src"] == "dbg.unknown();")
        failed = next(r for r in checks if r["script"] == bad["script"])["result"]
        assert not failed["compiled"] and failed["diagnostics"]
        assert [r["kind"] for r in rows if r["kind"] in ("source", "check", "raw_reply")
                and r["data"]["call"] == bad["call"]] == ["source", "check", "raw_reply"]
        assert any(r.get("result")==tools for r in data("mcp_out"))
        assert any(r.get("result",{}).get("content")==[{"type":"text","text":help_text}] for r in data("mcp_out"))
        assert any(r.get("result")==invalid for r in data("mcp_out"))
        assert any(r.get("result")==result for r in data("mcp_out"))
        assert any("x"*50000 in json.dumps(r) for r in data("raw_reply"))
        verify_live_queries(data, counts)
        events=data("engine")
        durations = [e for e in events if e["event"]=="call_duration"]
        assert any(e["elapsed_us"] >= 3000000 for e in durations), durations
        for entry in durations:
            states = [e["state"] for e in events if e["event"]=="expr_call" and e.get("call")==entry["call"]]
            assert states == ["dispatch","returned"], states
        assert any(e["event"]=="memory" and e["sampled"] for e in events)
        assert [e["seq"] for e in events]==list(range(1,len(events)+1))
        assert {"stopped","resumed","exited"} <= {e["state"] for e in events if e["event"]=="thread"}
        assert {"begin","end"} <= {e["state"] for e in events if e["event"]=="callback"}
        if os.uname().machine=="x86_64":
            # Check that at least one queued int3 took the late-hit path.
            assert any(e.get("reason")=="removed_breakpoint" and e["detail"] for e in events)
        for pid,scoped in batches.items():
            hit = next(i for i,e in enumerate(events) if e["event"]=="callback" and
                       e["state"]=="begin" and e["tid"]==pid)
            start = max(i for i,e in enumerate(events[:hit]) if e.get("name")=="pointId")
            active=set()
            requests=[]
            peak=0
            for e in events[start:hit]:
                if e["event"]!="thread" or e["pid"]!=pid: continue
                if e["state"]=="requested":
                    active.add(e["tid"])
                    requests.append(e["tid"])
                    peak=max(peak,len(active))
                elif e["state"]=="resumed":
                    active.discard(e["tid"])
            assert not active and peak<=3, (pid,peak,requests)
            if scoped:
                assert requests==[pid], requests
            else:
                assert len(set(requests))==7 and len(requests)==13, requests
        errors=[e for e in events if e["event"]=="callback_error"]
        assert len(errors)==2 and all(e["message"]=="audit failure after finish" and e["probe"] for e in errors),errors
        for e in errors:
            assert any(b["event"]=="callback" and b["state"]=="begin" and
                       all(b[k]==e[k] for k in ("tid","probe","callback")) for b in events),e
        steps=[i for i,e in enumerate(events) if e["event"]=="step" and e["state"]=="begin" and e["mode"]=="finish"]
        assert len(steps)==2
        for full,i in enumerate(steps):
            j=next(k for k in range(i,len(events)) if events[k]["event"]=="step" and events[k]["state"]=="completed")
            step=events[i:j]
            if os.uname().machine=="x86_64":
                start=next(k for k in range(i-1,-1,-1) if events[k]["event"]=="callback" and
                           events[k]["state"]=="begin" and events[k]["tid"]==step[0]["tid"])
                assert any(e.get("action")=="removed" for e in events[start:i])
                assert not any(e.get("state")=="requested" and e.get("reason")=="interrupt"
                               for e in events[start:i]),events[start:i]
            interrupts=[e["tid"] for e in step if e.get("state")=="requested" and
                        e.get("reason")=="interrupt" and e["tid"]!=step[0]["tid"]]
            assert sum(e.get("state")=="guard" for e in step)==1,step
            private=any(e.get("state")=="guard_armed" and e["mode"]=="hardware" for e in step)
            if full:
                assert any(e.get("state")=="armed" and e["mode"]=="software" for e in step),step
                assert not private and interrupts,step
            if private:
                assert not interrupts,step
            # Even with software guards, at most one install and one cleanup per peer.
            assert all(interrupts.count(t)<=2 for t in set(interrupts)),step
        assert sum(e.get("action")=="signalOn" for e in events)==9
        notices = [e["script"] for e in events if e.get("action")=="jsonBigInt"]
        assert len(notices)==len(set(notices))==6, notices
        assert {"waiting","answered"} <= {e["state"] for e in events if e["event"]=="input"}
        assert {int(e["call"]) for e in events if "call" in e} <= {e["call"] for e in data("dispatch")}
        report=subprocess.check_output([bins/"aidbg","audit","report",path],text=True)
        assert "gaps 0, end marker true" in report and "check errors 1" in report and "Longest observed" in report, report
        assert "recorded callback errors 2" in report and "HIGH callback error" in report and "audit failure after finish" in report,report
        assert "96 hits on 1 TID" in report and "96 hits after script ended" in report, report
        interrupts = sum(e.get("state")=="requested" and e.get("reason")=="interrupt" for e in events)
        assert f"Interrupt requests {interrupts}," in report and "cumulative stopped thread-time" in report,report
        legacy=root/"old.jsonl"
        replies=[r for r in rows if r["kind"]=="raw_reply" and "callback_error" in json.dumps(r)]
        assert replies
        legacy.write_text("".join(json.dumps(dict(r,n=i))+"\n" for i,r in enumerate([rows[0],replies[0],replies[0],rows[-1]],1)))
        old=subprocess.check_output([bins/"aidbg","audit","report",legacy],text=True)
        assert old.count("HIGH callback error")==1 and "count unknown" in old,old
        again=subprocess.run([bins/"aidbg","mcp","--audit-log",path],input=b"",capture_output=True)
        assert again.returncode and path.read_text()==text
        interrupted = root / "interrupted.jsonl"
        interrupted.write_text(text[:text.rfind("\n",0,-1)] + '\n{"n":')
        partial = subprocess.check_output([bins/"aidbg","audit","report",interrupted],text=True)
        assert "Incomplete audit" in partial and "end marker false" in partial, partial
        print("Verified private audit, independent callback capture, source-line feedback and raw vs rendered replies")


if __name__=="__main__":
    check(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
