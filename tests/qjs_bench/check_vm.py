"""Compare public GDB loop semantics and resume a script across real steps."""
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import bench
from session import validate_bound_gdb


def run(client, server, fixture):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
        sock = str(Path(directory) / "sock")
        proc = subprocess.Popen([server, "--socket", sock, "--state-dir", directory],
                                env={**os.environ, "DEBUGINFOD_URLS": ""})
        cleanup.callback(bench.stop, proc)
        bench.wait_for_socket(proc, sock)
        c = bench.connect(cleanup, client, sock, None)
        pid = c.tool("run", path=fixture, arg=["frame-fields"], pause=True)["result"]["pid"]

        def gdb(cmd, error=False):
            reply = c.tool("gdb", command=cmd, error=error)
            assert reply["paused_threads"] == [pid], reply
            if error:
                assert reply["error"] or reply["target_error"], reply
                return reply["error"], reply["target_error"]
            return [row["value"]["text"] for row in reply["output"] if row["value"]["kind"] == "fmt"]

        results = []
        try:
            for command, expected in [
                ("set $i=0; set $sum=0; while $i<3; set $x=packet.tail[$i]; set $sum=$sum+$x; set $i=$i+1; end; p $sum", ["28"]),
                ("set $i=0; set $sum=0; while $i<2; set $x=context_data[$i]; set $sum=$sum+$x; set $i=$i+1; end; p $sum", ["3"]),
                ("set $i=0; set $p=packet.node; while $p!=0; set $x=$p->value; set $i=$i+$x; set $p=$p->next; end; p $i", ["41"]),
                ("set $i=0; while $i<5; set $i=$i+1; if $i<3; loop_continue; end; if $i==4; loop_break; end; p $i; end; p $i", ["3","4"]),
                ("set $i=0; while $i<1; set $x=packet.flag; set $i=$i+1; end; p $x", ["5"]),
                ("set $i=0; while $i<1; set $x=0 && *(int *)0; set $i=$i+1; end; p $x", ["0"]),
                ("set $i=0; set $x=1; while $i<2; set $a=$x+1; set $x=packet.node; set $i=$i+1; end; p $a->value", ["29"]),
                ("set $i=0; while $i<1; set $x=010; set $i=$i+1; end; p $x", ["8"]),
                ("set $i=0; while $i<1; set $x=65536+$i; set $i=$i+1; end; p $x", ["65536"]),
            ]:
                rows = gdb(command)
                assert rows == expected, (command, rows)
                results.append(rows)
            for command in [
                "set $i=1; while $i<3; set $i=$i+1; set $x=1/0; end",
                "set $i=2147483647; while $i>0; set $i=$i+1; end",
                "while 1; set $x=packet[0]; loop_break; end",
            ]:
                results.append(gdb(command, True))
                results.append(gdb("p $i"))
        finally:
            c.script("await dbg.kill();")
        validate_bound_gdb(c, fixture, set())
        return results


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        fixture = str(Path(directory) / "fixture")
        subprocess.run(["gcc", "-g", "-O0", "-fno-omit-frame-pointer", "-pthread", "-gdwarf-4",
                        "-no-pie", bench.TESTS/"session_fixture.c", bench.TESTS/"session_connections.c",
                        "-ldl", "-o", fixture], check=True)
        client, baseline, *candidates = sys.argv[1:]
        assert candidates
        reference = run(client, baseline, fixture)
        for candidate in candidates:
            result = run(client, candidate, fixture)
            assert result == reference, (candidate, result, reference)
            print("PASS", candidate, flush=True)
