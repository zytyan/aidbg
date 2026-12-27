"""Compare two release builds on the same running two-thread fixture.

python3 tests/memory_plan_bench.py OLD_BIN_DIR NEW_BIN_DIR gcc-fixture > samples.jsonl
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from server_fixture import wait_for_socket
from session import Client


GDB = {
    "fields": "p global_context.type; p global_context.length; p global_context.data",
    "printf": 'printf "%u %u %p",global_context.type,global_context.length,global_context.data',
    "sparse": 'printf "%u %p",global_context.type,global_context.data',
    "record": "p global_context",
    "array": "p packet.tail",
    "chain": "p packet.node->value + packet.node->next->value",
    "repeat": "p packet.tail[0]@3",
}
C_FIELDS = {
    "c.record": "return h->type + h->length + (h->data!=0);",
    "c.sparse": "return h->type + (h->data!=0);",
    "c.repeated": "unsigned n=0;for(int i=0;i<16;i++) n+=h->length;return n;",
}


def measure(bins, fixture, repeats, root):
    sock = root / "socket"
    audit = root / "events.jsonl"
    server = subprocess.Popen([bins/"aidbg-server", "--socket", sock, "--state-dir", root])
    requests = {}
    try:
        wait_for_socket(server, sock)
        c = Client.__new__(Client)
        c.counter = 0
        c.process = subprocess.Popen([bins/"aidbg", "mcp", "--audit-log", audit],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            c.rpc("initialize", protocolVersion="2024-11-05", capabilities={},
                  clientInfo={"name":"memory-plan-benchmark","version":"1"})
            c.write({"jsonrpc":"2.0","method":"notifications/initialized"})
            c.rpc("tools/call", name="connect", arguments={
                "socket":str(sock),"session":os.urandom(24).hex(),"new_session":True})
            with subprocess.Popen([fixture, "attach-heartbeat"], stdout=subprocess.PIPE) as app:
                try:
                    assert app.stdout.readline() == b"ready\n"
                    c.tool("attach", pid=app.pid, scratchpad=False)
                    for i in range(repeats + 1):
                        for case, cmd in GDB.items():
                            reply = c.tool("gdb", command=cmd)
                            assert not reply["paused_threads"] and "Error:" not in str(reply["output"]), reply
                            requests[c.counter] = (i, case)
                        for case,body in C_FIELDS.items():
                            source="extern struct Header global_context;int main(void){const struct Header *h=&global_context;"+body+"}"
                            reply=c.tool("c_run",src=source)
                            assert reply["result"]["rc"]=={"c.record":45,"c.sparse":43,"c.repeated":32}[case],reply
                            assert not reply["paused_threads"], reply
                            requests[c.counter] = (i, case)
                    c.gdb("detach")
                finally:
                    app.kill()
        finally:
            c.close()
    finally:
        server.terminate()
        server.wait(5)

    calls = {}
    stops = {}
    for row in map(json.loads, audit.read_text().splitlines()):
        d = row["data"]
        if row["kind"] == "dispatch" and d["rpc_id"] in requests:
            i, case = requests[d["rpc_id"]]
            calls[d["call"]] = dict(iteration=i, case=case, memory=[], vectors=[], stops=[])
        assert row["kind"] != "gap", row
        if row["kind"] != "engine" or d.get("call") not in calls:
            continue
        sample = calls[d["call"]]
        if d["event"] == "memory":
            assert not d["write"], d
            sample["memory"].append(d["length"])
        if d["event"] == "read_vector":
            sample["vectors"].append(d["ranges"])
        if d["event"] == "thread":
            key = (d["call"], d["identity"])
            if d["state"] == "stopped":
                assert key not in stops
                stops[key] = d["us"]
            if d["state"] == "resumed":
                sample["stops"].append(d["us"] - stops.pop(key))
    assert not stops and len(calls) == len(requests)
    for sample in calls.values():
        # GDB may resolve a global without a frame. Compare observed stops
        # across builds. The pure C readers never need a thread snapshot.
        if sample["case"] in C_FIELDS:
            assert not sample["stops"], sample
        assert sample["memory"], sample
        sample["reads"] = len(sample["memory"]) - sum(n - 1 for n in sample["vectors"])
    return list(calls.values())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("before", "after", "fixture"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--repeats", type=int, default=10)
    args = parser.parse_args()
    for pair in range(args.rounds):
        for build in (("before","after") if pair % 2 == 0 else ("after","before")):
            with tempfile.TemporaryDirectory() as directory:
                rows = measure(getattr(args,build).resolve(), args.fixture.resolve(), args.repeats, Path(directory))
                print(json.dumps(dict(build=build, pair=pair, rows=rows)), flush=True)
