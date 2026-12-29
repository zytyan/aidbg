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
import signal
from session import Client, assert_rc
from snapshot_timing import memory_kib, run_round

HIT = """#include <aidbg.h>
int main(void) {
    aidbg_listen {
        aidbg_breakpoint("fixture_stop") {
            target_local argument;
            return argument->length;
        }
        aidbg_timeout(3000ms) { break; }
    }
    return -1;
}"""
INSPECT = """
extern struct Packet packet;
int main(void) {
    int sum=0;
    for (int i=0; i<100; i++)
        sum+=packet.length+packet.node->next->value;
    return sum;
}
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
            script=reply["result"]["script_id"] if name in ("c_run","script_wait","script_cancel") else None
            self.requests.append((label,name,script))
        return reply

    def execute(self,label,src,rc,**args):
        page=self.call(label,"c_run",src=src,result_wait_ms=5000,**args)["result"]
        assert_rc(page,rc)
        for field in ("compile_us","vm_us","bind_us","map_us"):
            self.samples["inner."+label+"."+field.removesuffix("_us")].append(page[field]/1000)
        return page

    def text(self, name):
        start = time.monotonic_ns()
        result = self.rpc("tools/call", name=name, arguments={})
        self.samples[name + ".text"].append((time.monotonic_ns() - start) / 1e6)
        assert not result.get("isError"), result
        if name == "status":
            self.requests.append(("status.text", "status", None))
        return result["content"][0]["text"]


def workload(c,socket,fixture):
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
    fd=os.pidfd_open(pid)
    try:
        ready=c.call("c.arm","c_run",src=HIT,until="armed")["result"]
        assert ready["status"]=="armed",ready
        c.execute("c.concurrent","extern struct Packet packet;int main(){return packet.length;}",3)
        c.call("startup.continue","gdb",command="continue")
        hit=c.call("script_wait","script_wait",script_id=ready["script_id"],result_wait_ms=3500)["result"]
        assert_rc(hit,3)
        c.samples["flow.run_to_hit"].append((time.monotonic_ns()-start)/1e6)
        c.samples["inner.hit"].append(hit["hits"]["longest_us"]/1000)
        for _ in range(5):
            assert not c.call("status","status")["paused_threads"]
            assert c.text("status")
            c.execute("c.simple","int main(void){return 6*7;}",42)
        assert c.call("shell.ps","shell",command=f"ps -p {pid} -o pid=")["result"]["stdout"].strip()==str(pid)
        for label,cmd in [
            ("registers","info registers"),("memory","x/16xb packet"),("stack.first","bt"),
            ("stack.repeat","bt"),("symbol","info symbol fixture_stop"),("disassemble","x/64i fixture_disassembly")
        ]:
            reply=c.call("gdb."+label,"gdb",command=cmd)
            text="\n".join(r["value"].get("text","") for r in reply["output"])
            assert text and not text.startswith("Error"),(label,text)
        for _ in range(4):
            c.execute("types.packet",INSPECT,3200)
        paused=c.execute("c.pause",f"#include <aidbg.h>\nint main(void){{aidbg_pause(one({pid}),50){{return aidbg_tid();}}return -1;}}",pid)
        assert paused["pauses"]["outstanding"]==0
        c.samples["inner.pause"].append(paused["pauses"]["total_us"]/1000)
        function="extern int fixture_status(unsigned, unsigned *); int main(){unsigned value=0; return fixture_status(7,&value) ? -1 : value;}"
        c.execute("c.native.first",function,1,tid=pid)
        c.execute("c.native.warm",function,1,tid=pid)
        c.call("launch.detach","gdb",command="detach")
    finally:
        try:signal.pidfd_send_signal(fd,signal.SIGKILL)
        except ProcessLookupError: pass
        os.close(fd)

    with subprocess.Popen([fixture,"attach-signals"],stdout=subprocess.PIPE) as target:
        try:
            assert select.select([target.stdout],[],[],5)[0] and target.stdout.readline()==b"ready\n"
            attached=c.call("attach","attach",pid=target.pid)
            assert not attached["paused_threads"]
            c.call("detach","gdb",command="detach")
        finally:
            target.kill()


def attribute(requests,log):
    prefix = "aidbg request timing "
    records = [json.loads(line[len(prefix) :]) for line in log.splitlines() if line.startswith(prefix)]
    workers=iter(r for r in records if "worker_ns" in r)
    labels={}
    for label,op,script in requests:
        row=next(workers,{})
        assert (row.get("operation"),row.get("script_id"))==(op,script),(label,row)
        assert sum(row["phases_ns"].values())==row["worker_ns"]
        labels[row["request_id"]]=label
    assert next(workers,None) is None
    for row in records:
        row["case"]=labels[row["request_id"]]
    assert any(r.get("phase")=="c_program" for r in records)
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
                    workload(client, socket, fixture)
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
