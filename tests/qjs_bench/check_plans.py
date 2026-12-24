"""Exercise GDB read plans against a live process, including scalar fallbacks."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import bench

SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

int shadow = 7;
int plain[4] = {1,2,3,4};
volatile int changing[4] = {5,6,7,8};
int *shared;
struct A { int x, gap, y; } first = {11,0,12};
struct B { int y, gap, x; } second = {21,0,22};

int main(void) {
    shared = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED || prctl(PR_SET_PTRACER, atol(getenv("TRACER")))) return 1;
    shared[3] = 33;
    // Keep a same-named local in frame zero at every sample.
    volatile int shadow = 12;
    puts("ready");
    fflush(stdout);
    while (shadow) {}
}
"""


def check(bins):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        sock, audit, fixture = root/"sock", root/"audit", root/"fixture"
        subprocess.run(["gcc", "-static", "-g", "-gdwarf-4", "-O0", "-x", "c", "-", "-o", fixture],
                       text=True, input=SOURCE, check=True)
        server = subprocess.Popen([bins/"aidbg-server", "--socket", sock, "--state-dir", root/"state"],
                                  env={**os.environ, "DEBUGINFOD_URLS": ""})
        stack.callback(bench.stop, server)
        bench.wait_for_socket(server, str(sock))
        proc = subprocess.Popen([fixture], env={"TRACER":str(server.pid)}, stdout=subprocess.PIPE)
        stack.callback(bench.stop, proc)
        assert proc.stdout.readline() == b"ready\n"
        c = bench.connect(stack, bins/"aidbg", sock, audit)
        c.tool("attach", pid=proc.pid, scratchpad=False)
        stack.callback(c.script, "await dbg.detach()", result_wait_ms=5000)
        # Keep system libc debug packages and cold symbol indexing outside
        # the loop budget. Only the following script RPCs count towards reads.
        c.tool("gdb", command="p plain[0]; p changing[0]; p shared[0]; p first.x; p second.y")
        requests = {}

        def run(command, expected, sizes, vectors=(), *, held=True):
            script = 'await dbg.withPauseAll(async () => { await fmt.gdb(' + json.dumps(command) + '); });'
            if not held:
                script = 'await fmt.gdb(' + json.dumps(command) + ');'
            reply = c.tool("script_run", src=script, result_wait_ms=5000)
            bench.validate("empty", reply)
            values = [r["value"]["text"].strip() for r in reply["output"] if r["value"]["kind"]=="fmt"]
            assert values == expected, (command, values)
            requests[c.counter] = (command, sizes, list(vectors), held)

        scan = "set $i=0; while $i<4; set $v=plain[$i]; set $i=$i+1; end; p $v"
        # Run identical bytecode in both contexts and again after resume.
        shadow = "set $i=0; while $i<2; set $v=shadow; set $i=$i+1; end; p $v"
        run(shadow, ["7"], [4,4], held=False)
        run(shadow, ["12"], [4,4])
        run(shadow, ["7"], [4,4], held=False)
        run(scan, ["4"], [4]*4, held=False)
        run('set $i=0; while $i<4; if plain[$i]==3; printf "%d", plain[$i]; end; set $i=$i+1; end',
            ["3"], [4]*5, held=False)
        run(scan, ["4"], [16])
        run(scan.replace("$i=0", "$i=1"), ["4"], [12])
        run(scan.replace("plain", "changing"), ["8"], [4]*4)
        run(scan.replace("plain", "shared"), ["33"], [8,4]*4)
        run(scan.replace("set $i=$i+1", "loop_break; set $i=$i+1"), ["1"], [4])
        run("set $p=&first; p $p->x; p $p->y; p $$; p $$", ["11","12","11","12"], [4,4], [2])
        run('set $p=&first; set $i=0; while $i<2; printf "%d %d %d|", $i,$p->x,$p->y; '
            'set $p=&second; set $i=$i+1; end', ["0 11 12|1 22 21|"], [4]*4, [2,2])
        # A temporary stop for a register must not change lexical lookup.
        mixed = c.tool("gdb", command="p $pc; p shadow; p shadow + ($pc == 0)")
        assert [r["value"]["text"] for r in mixed["output"]][-2:] == ["7","7"], mixed
        explicit = c.script('console.log((await dbg.thread(dbg.pid).eval("shadow")).value)')
        assert any(row["value"].get("values")==[12] for row in explicit["output"]), explicit
        stack.close()
        rows = list(map(json.loads, audit.read_text().splitlines()))
        assert all(row["kind"] != "gap" for row in rows)
        calls = {row["data"]["call"]:row["data"]["rpc_id"] for row in rows if row["kind"]=="dispatch"}
        for rpc, (command, sizes, vectors, held) in requests.items():
            events = [r["data"] for r in rows if r["kind"]=="engine" and calls[r["data"]["call"]]==rpc]
            if not held:
                assert not any(e["event"]=="thread" for e in events), command
            reads = [e["length"] for e in events if e["event"]=="memory"]
            batches = [e["ranges"] for e in events if e["event"]=="read_vector"]
            assert (reads, batches) == (sizes, vectors), (command, reads, batches)
        print("PASS", len(requests), "GDB read plans and fallbacks")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
