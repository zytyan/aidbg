"""Run disposable fixtures through the script API and compare stops with native GDB."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from server_fixture import wait_for_socket
from session import Client, logs


def native(binary, start, commands):
    args = ["gdb", "-q", "-nx", "-batch", str(binary)]
    for command in ["set disable-randomization off", "set debuginfod enabled off",
                    f"tbreak {start}", "run", *commands,
                    'printf "STOP=%p,%d\\n", $pc, seen', 'frame']:
        args += ["-ex", command]
    text = subprocess.check_output(args, text=True, timeout=10, stderr=subprocess.STDOUT)
    match = re.search(r"STOP=(0x[0-9a-f]+),(\d+)", text)
    assert match, text
    return int(match[1], 16), int(match[2]), int(re.findall(r"at .*?\.c:(\d+)", text)[-1])


def compare(client, binary, start, commands, expected, ts=None, full=False):
    reference = native(binary, start, commands) if shutil.which("gdb") else None
    client.tool("run", path=str(binary), pause=True)
    try:
        action = ts or f'await t.fmt.gdb({json.dumps("; ".join(commands))});'
        reply = client.script("""
            const bp = dbg.softwareBreakpoint("%s.c:%d");
            const at = bp.listLocationsNow()[0];
            bp.remove();
            const slots = [];
            if (%s) {
                for (let i=0; i<4; ++i) slots.push(dbg.hardwareBreakpoint(at+BigInt(256+i*4)));
            }
            await dbg.thread(dbg.pid).withPauseThis(async t=>{
                await t.runToAddress(at);
                %s
                const f = (await t.backtrace(1))[0];
                console.log(f.pc.toString(16), Number(await t.fmt.gdb("p/d seen")),f.line);
            });
            for (const p of slots) p.remove();
        """ % (binary.name, start, str(full).lower(), action), result_wait_ms=5000)
        pc,seen,line = logs(reply)[-1]
        got = (int(pc,16),seen,line)
        print(binary.name,start,commands,ts or "GDB",full,got,reference,flush=True)
        if reference:
            assert got == reference, (got, reference, reply)
        elif binary.name=="opt" or (binary.name=="inline" and commands[-1]=="step"):
            # Optimizers can assign the first instruction to the signature
            # or reorder the inlined statements. Check the actual callee.
            name = subprocess.check_output(["addr2line","-f","-i","-e",binary,hex(got[0])],
                                           text=True).splitlines()[0]
            assert name == ("tail_c" if binary.name=="opt" else "bump") and seen==0, reply
        else:
            assert line == expected, reply
    finally:
        client.script("await dbg.kill();")


def transfer(client,binary,start,cmd,lines,full=False):
    client.tool("run",path=str(binary),pause=True)
    ext = ".c" if binary.name=="jump" else ".cc"
    try:
        reply=client.script("""
            const done = createCompletion();
            const slots = [];
            const start = dbg.softwareBreakpoint("%s:%d", async hit=>{
                hit.breakpoint.remove();
                const t = hit.thread;
                await t.fmt.gdb(%s);
                const f = (await t.backtrace(1))[0];
                console.log(f.line, f.pc.toString(16),Number(await t.fmt.gdb("p/d seen")),f.symbol);
                for (const slot of slots) slot.remove();
                done.complete();
            });
            if (%s) {
                for (let i=0;i<=32;i++) {
                    try { slots.push(dbg.hardwareBreakpoint(start.address+BigInt(512+i*4))); }
                    catch (e) { if (!String(e).includes("slots exhausted")) throw e; break; }
                }
            }
            await fmt.gdb("continue");
            if (!await done.wait(2000)) throw Error("lost transfer");
            await dbg.waitExit(2000);
        """ % (binary.name+ext,start,json.dumps(cmd),str(full).lower()),result_wait_ms=5500)
        print("transfer",binary.name,start,cmd,logs(reply),flush=True)
        line,pc,seen,symbol = logs(reply)[0]
        expected = {7:("inner",0),16:("outer",52),22:("main",94)} if binary.name=="nested" else {}
        fn,value = expected.get(start,("main",0))
        assert symbol.split("(")[0]==fn and seen==value,reply
        # GCC can attribute a landing pad's CET/BTI instruction to the
        # preceding block. Keep the actual stop PC for the GDB comparison.
        if ext==".cc" and line is not None and line not in lines:
            at = int(pc,16)
            insn = subprocess.check_output(["objdump","-d",f"--start-address={at}",
                f"--stop-address={at+4}",binary],text=True)
            assert re.search(rf"^\s*{at:x}:.*\b(endbr64|bti)\b",insn,re.M), (insn,reply)
            loc = subprocess.check_output(["addr2line","-e",binary,hex(at+4)],text=True)
            line = int(loc.rsplit(":",1)[1].split()[0])
        # Clang may emit line 0 for the landing pad before the catch body.
        assert line in lines or (line is None and ext==".cc"),reply
        return int(pc,16),seen
    finally:
        if client.tool("status")["paused_threads"]:
            client.script("await dbg.kill();")


def check(client, tmp):
    src = Path(__file__).parent/"source-step"
    for name, flags in [("probe",["-O0"]),("inline",["-O2"]),("opt",["-O2"]),("multi",["-O0"]),("exception",["-O0"]),("nested",["-O0"]),("jump",["-O0"]),("shared",["-O0","-pthread"])]:
        cpp = name in ("multi","exception","nested","shared")
        subprocess.run([os.environ.get("CXX","g++") if cpp else os.environ.get("CC","gcc"),
                        "-g","-no-pie",*flags,str(src/(name+(".cc" if cpp else ".c"))),"-o",str(tmp/name)],check=True)
    for start,cmd,line in [(15,"step",3),(16,"next",17),(18,"next",17),(18,"until",17),
                           (18,"until 20",20),(8,"until 9",9),(8,"until 11",20),(16,"until +1",17)]:
        compare(client,tmp/"probe",start,[cmd],line)
    compare(client,tmp/"probe",16,["step 2"],4)
    compare(client,tmp/"probe",16,["next 2"],18,"await t.next(2);")
    compare(client,tmp/"probe",18,["until"],17,"await t.until();")
    compare(client,tmp/"probe",16,["step"],3,"await t.step();")
    compare(client,tmp/"probe",16,["next"],17,"await t.next();")
    compare(client,tmp/"probe",8,["until 9"],9,"await t.until(9);",True)
    compare(client,tmp/"probe",8,["until 11"],20,'await t.until("probe.c:11");',True)
    for op in ["step","next","until"]:
        compare(client,tmp/"opt",7,[op],3)
    for op,line in [("step",3),("next",9)]:
        compare(client,tmp/"inline",7,["next",op],line)
    # Force the outer await to resume while an async hit is still live.
    # A late waiter on an already completed signal must wait for cleanup too.
    client.tool("run",path=str(tmp/"probe"),pause=True)
    reply=client.script("""
        let enter = () => {}, release = () => {};
        const entered = new Promise<void>(resolve=>{ enter=resolve; });
        const gate = new Promise<void>(resolve=>{ release=resolve; });
        const ready = createCompletion(), done = createCompletion();
        let returned = false;
        dbg.softwareBreakpoint("probe.c:16", async hit=>{
            hit.breakpoint.remove();
            ready.complete();
            enter();
            await gate;
            await hit.thread.next();
            done.complete();
            returned = true;
        });
        await fmt.gdb("continue");
        await entered;
        const late = ready.wait(0), early = done.wait(2000), timer = sleep(1);
        release();
        if (!await late || !returned || !await early) throw Error("outer waiter raced hit");
        await timer;
        await dbg.waitExit(2000);
        console.log(returned);
    """,result_wait_ms=5000)
    assert logs(reply)==[[True]],reply

    for start,cmd in [(14,"next"),(14,"ni"),(14,"until 15"),(8,"next"),(5,"finish"),(5,"step")]:
        transfer(client,tmp/"jump",start,cmd,[12],cmd=="until 15")
    # Exercise the second glibc entry that shares an early unwind hook
    # but restores the stack and performs the actual branch elsewhere.
    if "CS_GNU_LIBC_VERSION" in os.confstr_names and os.confstr("CS_GNU_LIBC_VERSION"):
        checked=tmp/"checked"/"jump"
        checked.parent.mkdir()
        subprocess.run([os.environ.get("CC","gcc"),"-g","-no-pie","-O0","-Dlongjmp=__longjmp_chk",
                        str(src/"jump.c"),"-o",str(checked)],check=True)
        transfer(client,checked,14,"next",[12])
    for start,cmd in [(7,"next"),(7,"until 8"),(7,"until"),(3,"finish")]:
        transfer(client,tmp/"exception",start,cmd,[9],cmd=="next")
    for start,line in [(22,23),(16,17),(7,9)]:
        transfer(client,tmp/"nested",start,"next",[line])
    # Four asynchronous steps use the same runtime hooks and landing pads.
    # Inside nested() the handler must be crossed before rethrow reaches worker().
    client.tool("run",path=str(tmp/"shared"),pause=True)
    reply=client.script("""
        const done = createCompletion();
        const stopped = new Set<number>();
        const point = dbg.softwareBreakpoint("shared.cc:19",async hit=>{
            await hit.thread.next();
            const frame = (await hit.thread.backtrace(1))[0];
            if (!frame.symbol?.includes("worker")) throw Error("stopped in inner catch");
            stopped.add(hit.thread.tid);
            if (stopped.size===4) {
                point.remove();
                done.complete();
            }
        });
        await fmt.gdb("continue");
        if (!await done.wait(4000)) throw Error("lost shared landing pad");
        const result=await dbg.waitExit(3000);
        console.log(stopped.size,result.kind==="exit" && result.reason==="code" && result.code);
    """,result_wait_ms=8000)
    assert logs(reply)==[[4,0]],reply
    # User breakpoints on the throwing path take priority over internal traps.
    client.tool("run",path=str(tmp/"exception"),pause=True)
    reply=client.script("""
        const done = createCompletion();
        let interrupted = false;
        const caught = dbg.softwareBreakpoint("exception.cc:3", hit=>{
            hit.breakpoint.remove();
            done.complete();
        });
        dbg.softwareBreakpoint("exception.cc:7", async hit=>{
            hit.breakpoint.remove();
            try { await hit.thread.next(); }
            catch(e) { interrupted = String(e).includes("interrupt"); }
        });
        await fmt.gdb("continue");
        if (!await done.wait(2000) || !interrupted) throw Error("catch point lost");
        await dbg.waitExit(2000);
        console.log(interrupted);
    """,result_wait_ms=5000)
    assert logs(reply)==[[True]],reply

    for method in ("softwareBreakpointOnce", "hardwareBreakpointOnce"):
        client.tool("run",path=str(tmp/"multi"),pause=True)
        reply=client.script("""
            let hits = 0;
            const point = dbg.%s("multi.cc:2", async hit => {
                ++hits;
                if (hit.breakpoint.listLocationsNow().length) throw Error("group still installed");
                hit.breakpoint.remove();
                await hit.thread.next();
                console.log((await hit.thread.backtrace(1))[0].line);
            });
            if (point.listLocationsNow().length !== 2) throw Error("expected two sites");
            point.disable(); point.enable();
            await fmt.gdb("continue");
            if (!await point.waitHit(2000) || hits !== 1) throw Error("async line callback did not finish");
            const exit = await dbg.waitExit(3000);
            console.log(hits, exit.kind === "exit" && exit.reason === "code" && exit.code);
        """ % method, result_wait_ms=5000)
        assert logs(reply)==[[3],[1,5]],reply

    client.tool("run",path=str(tmp/"multi"),pause=True)
    try:
        reply=client.script("""
            // Leave one hardware slot free. A two-location insertion must
            // fail atomically and return the first slot to the bank.
            const base = (await dbg.requireSymbol("main")).address;
            const slots = [];
            for (let i=0;i<=32;i++) {
                try { slots.push(dbg.hardwareBreakpoint(base+BigInt(i*4))); }
                catch (e) { if (!String(e).includes("slots exhausted")) throw e; break; }
            }
            if (!slots.length || slots.length>32) throw Error("hardware bank size");
            slots.pop()!.remove();
            let failed = false;
            try { dbg.hardwareBreakpoint("multi.cc:2"); }
            catch(e) { failed = String(e).includes("slots exhausted"); }
            if (!failed) throw Error("expected hardware bank exhaustion");
            dbg.hardwareBreakpoint(base+512n).remove();
            for (const slot of slots) slot.remove();

            const addresses = new Set<bigint>();
            const done = createCompletion();
            const bp=dbg.softwareBreakpoint("multi.cc:2", async hit=>{
                addresses.add(hit.address);
                await hit.thread.next();
                if ((await hit.thread.backtrace(1))[0].line!==3) throw Error("wrong template stop");
                if (addresses.size===2) {
                    hit.breakpoint.remove();
                    done.complete();
                }
            });
            const sites=bp.listLocationsNow();
            if(sites.length!==2) throw Error("expected two template instances");
            bp.disable(); bp.enable();
            await fmt.gdb("continue");
            if (!await done.wait(2000)) throw Error("did not hit both template instances");
            if (!sites.every(at=>addresses.has(at))) throw Error("wrong site address");
            console.log(bp.listLocationsNow().length);
            await dbg.waitExit(2000);
        """)
        assert logs(reply)==[[0]],reply
    finally:
        if client.tool("status")["paused_threads"]:
            client.script("await dbg.kill();")


if __name__=="__main__":
    bins=Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as path:
        tmp=Path(path)
        socket=tmp/"source.sock"
        server=subprocess.Popen([bins/"aidbg-server","--socket",socket,"--state-dir",tmp])
        try:
            wait_for_socket(server,socket)
            client=Client(str(bins/"aidbg"),str(socket),os.urandom(20).hex())
            try:
                check(client,tmp)
            finally:
                client.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
