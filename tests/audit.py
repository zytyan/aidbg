"""Exercise real MCP frames, script source maps and asynchronous engine events."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from server_fixture import wait_for_socket
import signal
from session import Client, assert_rc
from extended_c import events

PROBE="""#include <aidbg.h>
int main(void) {
    int sum=0;
    aidbg_listen {
        aidbg_breakpoint("fixture_stop") {
            target_local argument;
            sum+=argument->length;
            if (sum>=6) break;
        }
        aidbg_timeout(3000ms) { break; }
    }
    return sum;
}"""


def check(bins, fixture):
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        log=root/"trace.jsonl"
        sock=root/"server.sock"
        token=os.urandom(24).hex()
        server=subprocess.Popen([bins/"aidbg-server","--socket",sock,"--state-dir",root])
        client=fd=None
        try:
            wait_for_socket(server,sock)
            client=Client(bins/"aidbg",str(sock),token,audit_path=log)
            pid=client.tool("run",path=str(fixture))["result"]["pid"]
            fd=os.pidfd_open(pid)
            path=root/"hit.c"
            path.write_text(PROBE)
            ready=client.tool("c_run",server=str(path),until="armed")["result"]
            sid=ready["script_id"]
            assert ready["status"]=="armed",ready
            first=client.c("extern struct Packet packet;int main(){return packet.length;}",result_wait_ms=0)
            repeated=client.wait(first["script_id"],result_wait_ms=2500)
            assert_rc(repeated,3)
            client.gdb("continue")
            done=client.wait(sid,result_wait_ms=4000)
            assert_rc(done,6)
            assert done["hits"]["observed"]==done["hits"]["delivered"]==2,done
            stopped=client.c(f"#include <aidbg.h>\nint main(void){{aidbg_pause(one({pid}),50){{return aidbg_tid();}}return 0;}}")
            assert_rc(stopped,pid)
            call=client.c("extern int fixture_sum(int,int); int main(void){return fixture_sum(19,23);}",tid=pid)
            assert_rc(call,42)
            invalid=client.c("int main(void){return unknown_data;}",invalid=True)
            assert "unknown_data" in invalid["error"]
            assert not client.tool("status")["paused_threads"]
            client.gdb("detach")
        finally:
            if client: client.close()
            server.terminate()
            server.wait(8)
            if fd is not None:
                try: signal.pidfd_send_signal(fd,signal.SIGKILL)
                except ProcessLookupError: pass
                os.close(fd)

        text=log.read_text()
        assert token not in text and not log.stat().st_mode & 0o077
        rows=[json.loads(line) for line in text.splitlines()]
        assert rows[0]["kind"]=="start" and rows[-1]["kind"]=="end"
        assert all(row["n"]==i for i,row in enumerate(rows,1))
        data=lambda kind:[row["data"] for row in rows if row["kind"]==kind]
        source={r["script"]:r for r in data("source")}
        checked={r["script"]:r["result"] for r in data("check")}
        assert source[sid]["src"]==PROBE and set(source)==set(checked) and len(source)==5,source
        assert not checked[invalid["script_id"]]["compiled"]
        assert checked[first["script_id"]]["compiled"]
        assert data("mcp_in") and data("mcp_out") and data("raw_reply")
        records=events(log)
        select=lambda event,script:[r for r in records if r["event"]==event and r.get("script")==script]
        probe=select("action",sid)
        assert [r["action"] for r in probe]==["armed","removed"] and probe[0]["line"]==4,probe
        hits=select("c_hit",sid)
        assert [r["state"] for r in hits]==["observed","delivered","released"]*2,hits
        assert len({(r["identity"],r["sequence"]) for r in hits})==2,hits
        assert all(r["probe"]==probe[0]["probe"] and source[sid]["call"]==r["call"] for r in hits),hits
        pauses=select("scope",stopped["script_id"])
        assert [r["state"] for r in pauses]==["acquired","released"],pauses
        assert [r["state"] for r in select("c_call",call["script_id"])]==["dispatch","returned"]
        assert select("c_failure",invalid["script_id"])[0]["stage"]=="compiling"
        for script in source:
            states=[r["state"] for r in select("script",script)]
            assert len([x for x in states if x in ("completed","failed")])==1,states
        report=subprocess.check_output([bins/"aidbg","audit","report",log],text=True)
        for marker in ["scripts 5, check errors 1, failed scripts 1", "C native calls dispatched 1, returned 1, unknown 0",
                       "C hits observed 2, delivered 2, released 2", f"script-{sid}.c:4", "2 paired hit stops",
                       "gaps 0, end marker true", "unknown_data"]:
            assert marker in report,report
        assert "Callback" not in report and "after script ended" not in report,report
        interrupted=root/"incomplete.jsonl"
        interrupted.write_text(text[:text.rfind("\n",0,-1)+1]+"{")
        partial=subprocess.check_output([bins/"aidbg","audit","report",interrupted],text=True)
        assert "Incomplete audit" in partial and "end marker false" in partial,partial
        print("C audit passed for asynchronous compilation, two hits, pause, native call, failure and partial logs")


if __name__=="__main__":
    check(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
