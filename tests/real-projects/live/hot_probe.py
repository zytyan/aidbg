"""Run with python3 hot_probe.py CACHE BIN_DIR after building the live M02 kit."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from run import Lab, CASES

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from session import Client, assert_rc, output, wait_for_socket


def check(client, lab):
    work = CASES["M02"](lab)
    lab.stack.callback(work.close)
    next(work)
    client.tool("attach", pid=lab.pids["cache"])
    # Keep the one-shot and bounded sampling paths independent. The active
    # service can hit the site while the observer is being resumed.
    for n in (1, 3):
        condition="if" if n==1 else "while"
        src=f'''#include <aidbg.h>
            int main(void){{
                int seen=0;
                {condition} (aidbg_wait(3000)) {{
                    if (aidbg_hit("process_command_ascii")) {{
                        printf("worker=%d\\n",aidbg_tid());
                        if (++seen == {n}) return 0;
                    }}
                }}
                return 1;
            }}'''
        armed=client.c(src,until="armed")
        assert armed["status"]=="armed" or armed["terminal"],armed
        next(work)
        done=client.wait(armed["script_id"])
        assert_rc(done,0)
        assert done["hits"]["delivered"]==n and output(done).count("worker=")==n,done
        assert not client.tool("status")["paused_threads"]
        assert " enabled " not in client.gdb("info breakpoints")
        lab.check()
    client.gdb("detach")
    next(work)
    lab.finish()
    print("Single and repeated observations cleanly disarmed, service responding after detach")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("bins", type=Path)
    args = parser.parse_args()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="hot-probe-")))
        sock = str(root / "aidbg.sock")
        server = stack.enter_context(subprocess.Popen([args.bins/"aidbg-server", "--socket", sock,
                                                       "--state-dir", root/"state"]))
        stack.callback(server.terminate)
        wait_for_socket(server, Path(sock))
        client = Client(str(args.bins/"aidbg"), sock, os.urandom(24).hex())
        stack.callback(client.close)
        with patch.dict(os.environ, AIDBG_TRACER_PID=str(server.pid)):
            lab = Lab(argparse.Namespace(case="M02", cache=args.cache, control=False), root, stack)
        lab.start()
        check(client, lab)
