"""Exercise all matched pairs and the watchdog using only our own disposable children."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
import tempfile

from run import CASES, Lab, run
from workload import require


def check_guard(cache, case):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="service-")))
        lab = Lab(argparse.Namespace(case=case, control=True, cache=cache), root, stack)
        lab.start(guard_errors=subprocess.PIPE)
        if case == "M04":
            # No exit here. The guard must notice missing responses on live sockets.
            lab.mc_process.send_signal(signal.SIGSTOP)
            expected = "no progress"
        else:
            # The master will respawn its child. Its replacement must not pass.
            with open(f"/proc/{lab.pids['worker']}/comm") as f:
                require(f.read().strip() == "nginx", "unexpected worker")
            fd = os.pidfd_open(lab.pids["worker"])
            stack.callback(os.close, fd)
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            expected = "worker exited"
        require(lab.guard.wait(timeout=5) == 1, expected)
        error = lab.guard.stderr.read().decode()
        require("FAIL " in error and expected in error, error)
        if case == "M04":
            require(lab.mc_process.poll() is None, "target unexpectedly exited")
        print("Detected", expected, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    args = parser.parse_args()
    for path in ("nginx/objs/nginx", "memcached/memcached"):
        sections = subprocess.check_output(["readelf", "-SW", args.cache / "kits" / path])
        require(b".debug_info" in sections, path)
    for case in CASES:
        for control in ([False] if case == "N00" else [True, False]):
            print(case, "control" if control else "case", flush=True)
            run(argparse.Namespace(case=case, cache=args.cache, control=control,
                                   directory=None, seconds=1, serve=False))
    for case in ("M04", "N01"):
        check_guard(args.cache, case)
    print("All live fixtures passed.")
