"""Exercise real ptrace stops. Every fixture must do useful work after detach."""
from contextlib import contextmanager
from pathlib import Path
import os
import select
import signal
import subprocess
import sys
import tempfile
import time

from session import Client, assert_rc, wait_for_socket
from extended_c import await_phase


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
                client.gdb("detach")
                app.stdin.write(b"b")
                first = line(app)[0]
                time.sleep(.04)
                app.stdin.write(b"bq")
                assert line(app)[0] > first and app.wait(2) == 0
            finally:
                if app.poll() is None:
                    app.kill()

    probe = """#include <aidbg.h>
    int main(void) {
        aidbg_listen { aidbg_breakpoint("svc_site") { return aidbg_tid(); } aidbg_timeout(2000ms) { break; } }
        return -1;
    }"""
    for mode in ("pid","sleep"):
        with fixture(mode) as app:
            ready = client.c(probe,until="armed")
            assert ready["status"]=="armed",ready
            app.stdin.write(b"s")
            done = client.wait(ready["script_id"], result_wait_ms=2500)
            assert_rc(done,app.pid)
            assert done["hits"]["delivered"]==1,done
            value, elapsed, beats, gap = line(app)
            assert value == (app.pid if mode == "pid" else 0)
            if mode == "sleep":
                assert elapsed >= 1000000 and beats > 50 and gap < 700000, (elapsed, beats, gap)

    with fixture("pid") as app:
        result = client.c("""
            extern char aidbg_probe_strings[70000];
            int main(void) {
                const char *a=aidbg_probe_strings;
                int hits=0;
                for (int i=0; i+2<70000; ++i)
                    if (a[i]=='Q' && a[i+1]=='Q' && a[i+2]=='Q') {
                        if (i!=65534+hits) return -1;
                        ++hits;
                    }
                return hits;
            }
        """, result_wait_ms=5000)
        assert_rc(result,2)
        text=client.gdb("x/3s &aidbg_probe_strings[0]")
        assert '"ABC"' in text and '"D"' in text,text[-250:]
        app.stdin.write(b"s")
        assert line(app)[0]==app.pid

    bump="extern int bump(int*);int main(void){int n=41;return bump(&n);}"
    with fixture("pid",False) as app:
        assert_rc(client.c("extern unsigned calls;int main(){return calls;}"),0)
        failed=client.c(bump,tid=app.pid,invalid=True)
        assert failed["calls"]["dispatched"]==0 and "scratch" in failed["error"].lower(),failed
        assert_rc(client.c("extern unsigned calls;int main(){return calls;}"),0)
        app.stdin.write(b"s")
        assert line(app)[0]==app.pid

    with fixture("pid") as app:
        result=client.c("extern int fork_return(void); int main(void){return fork_return();}",
                        tid=app.pid,result_wait_ms=5000)
        assert_rc(result,23)
        app.stdin.write(b"s")
        assert line(app)[0]==app.pid

    with fixture("sleep") as app:
        app.stdin.write(b"s")
        time.sleep(.4)
        result=client.c("extern int slow(void); int main(){return slow();}",tid=app.pid,result_wait_ms=5000)
        assert_rc(result,42)
        value, elapsed, *_=line(app)
        assert value==0 and 1000000<=elapsed<1500000,(value,elapsed)

    # Borrowing the interrupted nanosleep's thread must wait for its original
    # return. If a real signal wins the race, restore the caller and reject
    # this invocation without poisoning the unused shared pointer.
    for interrupt in (False,True):
        with fixture("sleep") as app:
            assert_rc(client.c("int main(){int a[1]={0};return a[0];}",tid=app.pid),0)
            app.stdin.write(b"s")
            time.sleep(.1)
            result=client.c(bump,tid=app.pid,result_wait_ms=60)
            assert result["status"]=="wait_timeout",result
            sid=result["script_id"]
            await_phase(client,sid,"preparing_call")
            if interrupt:
                os.kill(app.pid,signal.SIGUSR1)
            result=client.wait(sid,result_wait_ms=4000)
            value, elapsed, beats, gap=line(app)
            if interrupt:
                assert "C_CALL_NOT_STARTED" in result["error"] and value==-4,(result,value,elapsed)
                assert result["restored"] and result["calls"]["dispatched"]==0,result
                assert_rc(client.c("extern unsigned calls;int main(){return calls;}"),0)
                assert_rc(client.c(bump,tid=app.pid),42)
            else:
                assert_rc(result,42)
                assert value==0 and elapsed>=1000000,(result,value,elapsed)
            assert beats>20 and gap<700000,(beats,gap)

    # A fault after dispatch has an unknown result. Preserve the actual
    # caller, block repeats, and retire the quarantine only on process exit.
    with subprocess.Popen([binary,str(server.pid),"pid"],stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,bufsize=0) as app:
        try:
            assert app.stdout.readline()==b"ready\n"
            client.tool("attach",pid=app.pid)
            source="extern int fault(void);int main(){return fault();}"
            result=client.c(source,tid=app.pid,result_wait_ms=3000,invalid=True)
            assert result["phase"]=="call_unknown" and not result["restored"],result
            assert result["calls"]["unknown"] and result["calls"]["dispatched"]==1,result
            assert "SIGSEGV" in result["error"],result
            sid=result["script_id"]
            for tool in ("script_cancel","script_wait"):
                same=client.tool(tool,script_id=sid,error=True)["result"]
                assert same["phase"]=="call_unknown" and not same["terminal"],same
            denied=client.tool("c_run",src=source,tid=app.pid,error=True)
            assert "C_CALL_RESULT_UNKNOWN" in str(denied),denied
            app.stdin.write(b"sb")
            assert line(app)[0]==app.pid
            first=line(app)[0]
            time.sleep(.04)
            app.stdin.write(b"bq")
            assert line(app)[0]>first and app.wait(3)==0
            until=time.monotonic()+3
            while True:
                done=client.tool("script_wait",script_id=sid,error=True)["result"]
                if done["terminal"]: break
                assert time.monotonic()<until,done
                time.sleep(.01)
            assert done["calls"]["unknown"] and done["phase"]=="failed",done
        finally:
            if app.poll() is None: app.kill()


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
