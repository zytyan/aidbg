"""Exercise real ptrace stops. Every fixture must do useful work after detach."""
from contextlib import contextmanager
from pathlib import Path
import os
import select
import subprocess
import sys
import tempfile
import time

from session import Client, logs, wait_for_socket


def line(app):
    assert select.select([app.stdout], [], [], 5)[0], ("target stalled", app.pid)
    value = app.stdout.readline()
    assert value, ("target died", app.poll())
    return list(map(int, value.split()))


def verify(client, server, binary):
    @contextmanager
    def fixture(mode, scratch=True):
        with subprocess.Popen([binary, str(server.pid), mode], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, bufsize=0) as app:
            try:
                assert app.stdout.readline() == b"ready\n"
                client.tool("attach", pid=app.pid, scratchpad=scratch)
                yield app
                assert not client.tool("status")["paused_threads"]
                client.script("await dbg.detach()")
                app.stdin.write(b"b")
                first = line(app)[0]
                time.sleep(.04)
                app.stdin.write(b"bq")
                assert line(app)[0] > first and app.wait(2) == 0
            finally:
                if app.poll() is None:
                    app.kill()

    for kind, body, mode in [
        ("softwareBreakpoint", "", "sleep"),
        ("hardwareBreakpoint", "", "sleep"),
        ("softwareBreakpointOnce", "await h.thread.stepi();", "pid"),
        ("softwareBreakpointOnce", "await h.thread.stepi();", "sleep"),
    ]:
        with fixture(mode) as app:
            client.script(f'dbg.{kind}("svc_site", async h=>{{console.log("hit");{body}}});')
            app.stdin.write(b"s")
            value, elapsed, beats, gap = line(app)
            assert value == (app.pid if mode == "pid" else 0)
            if mode == "sleep":
                assert elapsed >= 1000000 and beats > 50 and gap < 700000, (elapsed, beats, gap)
            status = client.script("console.log(dbg.pid)")
            assert logs(status) == [["hit"], [app.pid]] and "SIGTRAP" not in str(status), status

    with fixture("pid") as app:
        result = client.script("""
            const a = (await dbg.requireSymbol("aidbg_probe_strings")).address;
            const hits = dbg.memory.search(fmt.bytesFromHex("51 51 51"), a, a+70000n);
            const text = await fmt.gdb("x/3s 0x"+a.toString(16));
            console.log(hits.length, hits[0]===a+65534n, hits[1]===a+65535n,
                        text.includes('"ABC"'), text.includes('"D"'));
        """)
        assert logs(result)[-1]==[2, True, True, True, True], result
        app.stdin.write(b"s")
        assert line(app)[0]==app.pid

    for scratch in (True,False):
        with fixture("pid",scratch) as app:
            result = client.script("""
                const b=(await dbg.requireSymbol("beats")).address;
                const a=(await dbg.requireSymbol("duration")).address;
                const before=dbg.memory.readUint64(b);
                const [r]=await dbg.thread(dbg.pid).injectSyscall(dbg.arch==="x86_64"?35n:101n,a,0n);
                console.log(r===0n,dbg.memory.readUint64(b)>before+50n);
            """,result_wait_ms=5000)
            assert logs(result)==[[True,True]],result
            app.stdin.write(b"s")
            assert line(app)[0]==app.pid

    with fixture("pid") as app:
        result=client.script("""
            const t=dbg.thread(dbg.pid);
            let failed="";
            try {await t.evalAllowTargetCalls("fault()")}catch(e){failed=String(e)}
            console.log(failed,(await t.evalAllowTargetCalls("fork_return()")).text);
        """,result_wait_ms=6000)
        assert "SIGSEGV" in logs(result)[0][0] and logs(result)[0][1]=="23",result
        app.stdin.write(b"s")
        assert line(app)[0]==app.pid

    with fixture("race") as app:
        client.script("""
            const b=dbg.softwareBreakpoint("race_site",h=>{});
            dbg.memory.writeUint32((await dbg.requireSymbol("gate")).address,1);
            const pending=dbg.thread(dbg.pid).evalAllowTargetCalls("slow()");
            await Promise.resolve();
            b.remove();
            try {await pending} catch (e) {if(!String(e).includes("pending target event")) throw e}
        """,result_wait_ms=5000)
        assert line(app)==[1<<32]

    with fixture("sleep") as app:
        app.stdin.write(b"s")
        time.sleep(.4)
        result=client.script("""
            const t=dbg.thread(dbg.pid);
            await t.injectSyscall(dbg.arch==="x86_64"?39n:172n);
            console.log((await t.evalAllowTargetCalls("slow()")).text);
        """,result_wait_ms=6000)
        assert logs(result)==[["42"]],result
        value, elapsed, *_=line(app)
        assert value==0 and 1000000<=elapsed<1400000,(value,elapsed)


if __name__=="__main__":
    bins=Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as root:
        path=root+"/socket"
        server=subprocess.Popen([bins/"aidbg-server","--socket",path,"--state-dir",root])
        try:
            wait_for_socket(server,path)
            client=Client(bins/"aidbg",path,"inferior-"+os.urandom(16).hex())
            try:
                verify(client,server,sys.argv[2])
            finally:
                client.close()
        finally:
            server.terminate()
            server.wait(5)
    print("Verified syscall crossings, concurrent progress, caller recovery, fork and post-detach heartbeat")
