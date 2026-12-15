"""Build a fresh participant directory, exercise the service and supervise the session."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import workload as traffic

HERE = Path(__file__).resolve().parent
CASES = dict(N00=traffic.balance, N01=traffic.balance, N02=traffic.balance,
             N03=traffic.cache, M01=traffic.arrivals, M02=traffic.pipeline,
             M03=traffic.memory, M04=traffic.expire,
             **{"X01" + v: traffic.inventory for v in "ABCD"})


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stop(proc):
    # Don't reap the group leader before killing any surviving nginx helpers.
    if proc.returncode is None:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5)


def worker(master):
    path = Path(f"/proc/{master.pid}/task/{master.pid}/children")
    for pid in path.read_text().split():
        if Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"nginx: worker process"):
            return int(pid)
    raise RuntimeError("worker not found")


class Lab:
    def __init__(self, args, root, stack):
        self.case = args.case
        self.fault = not args.control and self.case != "N00"
        self.kits = args.cache.resolve() / "kits"
        self.root = root
        self.stack = stack
        self.pids = {}
        self.probes = {}
        self.origins = {}
        self.shards = []
        self.started = time.monotonic()
        (root / "logs").mkdir()
        self.env = os.environ.copy()
        if "AIDBG_TRACER_PID" in self.env:
            pid = int(self.env["AIDBG_TRACER_PID"])
            traffic.require(pid > 0 and Path(f"/proc/{pid}").stat().st_uid == os.getuid(),
                            "expected a running debugger owned by the current user")
            self.sources("tracer", "tracer")
            self.env["LD_PRELOAD"] = str(root / "src/tracer/tracer.so")

    def log(self, message):
        with (self.root / "logs/client.log").open("a") as out:
            print(f"{time.time():.3f}", message, file=out)
        print(f"+{time.monotonic()-self.started:.2f}s", message, flush=True)

    def sources(self, name, bundle):
        dest = self.root / "src" / name
        shutil.copytree(self.kits / bundle, dest)
        for path in [*dest.rglob("*"), dest]:
            if path.name == ".git" or path.name.endswith((".orig", ".rej", ".patch", ".diff")):
                raise RuntimeError(path)
            os.utime(path, (1700000000, 1700000000), follow_symlinks=False)

    def launch(self, name, cmd, port, cwd=None):
        with (self.root / "logs" / (name + ".log")).open("a") as log:
            proc = subprocess.Popen(cmd, cwd=cwd or self.root, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=log, start_new_session=True,
                                    env=self.env if name not in self.origins else None)
        self.stack.callback(stop, proc)
        self.pids[name] = proc.pid
        for _ in range(100):
            traffic.require(not os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT),
                            f"{name} failed, see {log.name}")
            try:
                with traffic.connect(port):
                    return proc
            except ConnectionRefusedError:
                time.sleep(.02)
        raise RuntimeError(name + " startup timed out")

    def memcached(self):
        bundle = "memcached"
        if self.fault:
            if self.case.startswith("M"):
                bundle = self.case
            elif self.case == "X01B":
                bundle = "M04"
        self.sources("memcached", bundle)
        if (self.kits / "libevent").is_dir():
            self.sources("libevent", "libevent")
        for name in (["east", "west"] if self.case.startswith("X") else ["cache"]):
            port = self.port = free_port()
            self.shards.append(port)
            self.mc_process = self.launch(name, [
                "src/memcached/memcached", "-l", "127.0.0.1", "-p", str(port), "-U", "0",
                "-t", "8", "-R", "1" if self.case == "M01" else "4",
                "-m", "16", "-o", "slab_automove=0"], port)
            # Consecutive connections before any business traffic cover one complete
            # round-robin cycle. Check them synchronously so even M01 starts healthy.
            for i in range(8):
                conn = self.stack.enter_context(traffic.connect(port))
                conn.sendall(b"version\r\n")
                traffic.require(conn.recv(128).startswith(b"VERSION "), "bootstrap")
                self.probes[f"{name}/{i}"] = ("mc", conn.fileno())
        if self.case == "M01":
            traffic.preheat(self)

    def upstream(self):
        shutil.copy(HERE / "origin.py", self.root)
        peers = []
        for name in ("A" if self.case == "N03" else "ABC"):
            directory = self.root / name
            directory.mkdir()
            traffic.deploy(directory, "v1")
            port = self.origins[name] = free_port()
            self.launch(name, [sys.executable, "../origin.py", str(port), name], port, directory)
            weight = {"A": 3, "B": 2, "C": 1}[name] if self.case == "N00" else 1
            peers.append(f"server 127.0.0.1:{port} weight={weight} max_conns=1 max_fails=1 fail_timeout=1s;")
        common = "upstream catalog {\n        " + "\n        ".join(peers) + "\n    }"
        settings = "proxy_next_upstream error timeout http_503;"
        if self.case == "N03":
            common += "\n    proxy_cache_path data keys_zone=local:1m inactive=1h;"
            settings = "proxy_cache local; proxy_cache_revalidate on; add_header X-Cache $upstream_cache_status;"
        return common, "location / { proxy_pass http://catalog; " + settings + " }"

    def inventory(self):
        writer = (HERE / "writer.py").read_text()
        if self.fault and self.case == "X01D":
            writer = writer.replace('key = f"{site}:', 'key = f"{region}:')
        (self.root / "writer.py").write_text(writer)
        east, west = self.shards
        prefix = "region" if self.fault and self.case == "X01A" else "site"
        if self.fault and self.case == "X01C":
            west = east
        return "", f"""location = /east {{
            set $memcached_key "$arg_site:$arg_id";
            memcached_pass 127.0.0.1:{east};
        }}
        location = /west {{
            set $memcached_key "$arg_{prefix}:$arg_id";
            memcached_pass 127.0.0.1:{west};
        }}"""

    def nginx(self):
        self.sources("nginx", self.case if self.fault and self.case.startswith("N") else "nginx")
        common, locations = self.inventory() if self.shards else self.upstream()
        self.front = free_port()
        (self.root / "nginx.conf").write_text(f"""daemon off;
master_process on;
worker_processes 1;
events {{ worker_connections 256; }}
http {{
    log_format requests '$msec "$request" $status $upstream_addr $upstream_status $upstream_cache_status';
    access_log logs/access.log requests;
    {common}
    server {{
        listen 127.0.0.1:{self.front};
        keepalive_requests 1000000;
        location = /health {{ access_log off; return 204; }}
        {locations}
    }}
}}
""")
        master = self.launch("nginx", ["src/nginx/objs/nginx", "-p", str(self.root) + "/",
                                       "-c", "nginx.conf"], self.front)
        traffic.require(traffic.http(self.front, "/health")[0] == 204, "nginx health")
        self.pids["worker"] = worker(master)
        conn = self.stack.enter_context(traffic.connect(self.front))
        self.probes["worker"] = ("http", conn.fileno())

    def start(self, guard_errors=None):
        if not self.case.startswith("N"):
            self.memcached()
        if not self.case.startswith("M"):
            self.nginx()
        ticket = CASES[self.case].__name__ + ".txt"
        details = dict(pids=self.pids, http=getattr(self, "front", None),
                       origins=self.origins, caches=self.shards)
        (self.root / "TASK.txt").write_text((HERE / "tasks" / ticket).read_text() +
            (HERE / "tasks/common.txt").read_text() + json.dumps(details, indent=2) + "\n")
        with ExitStack() as startup:
            parent, child = map(startup.enter_context, socket.socketpair())
            self.guard = subprocess.Popen([sys.executable, HERE / "watchdog.py",
                json.dumps([self.pids, self.probes, child.fileno()])],
                stdin=subprocess.PIPE, stderr=guard_errors, start_new_session=True,
                pass_fds=[child.fileno(), *(fd for _, fd in self.probes.values())])
            self.stack.callback(stop, self.guard)
            child.close()
            parent.settimeout(5)
            traffic.require(parent.recv(1) == b"1", "watchdog failed to start")

    def check(self):
        traffic.require(self.guard.poll() is None, "watchdog exited")

    def finish(self):
        self.guard.stdin.close()
        traffic.require(self.guard.wait(timeout=5) == 0, "watchdog failed")
        for name, pid in self.pids.items():
            for task in Path(f"/proc/{pid}/task").iterdir():
                try:
                    status = (task / "status").read_text()
                except FileNotFoundError:  # helper thread finished
                    continue
                state = status.split("State:", 1)[1].split()[0]
                traffic.require(state not in ("T", "t", "Z"), f"{name}/{task.name} left in {state}")


def run(args):
    with ExitStack() as stack:
        if args.directory:
            root = args.directory.resolve()
            if any((parent / ".git").exists() for parent in root.parents):
                raise ValueError("place the participant directory outside Git worktrees")
            root.mkdir(mode=0o700)
        else:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="service-")))
        lab = Lab(args, root, stack)
        lab.start()
        work = CASES[args.case](lab)
        stack.callback(work.close)
        next(work)
        lab.check()
        print(f"READY {root}/TASK.txt", flush=True)
        end = time.monotonic() + args.seconds
        try:
            while args.serve or time.monotonic() < end:
                time.sleep(1)
                lab.check()
                next(work)
        except KeyboardInterrupt:
            pass
        lab.finish()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--control", action="store_true", help="run the matched stock build")
    parser.add_argument("--directory", type=Path, help="new participant directory to retain")
    parser.add_argument("--seconds", type=float, default=0, help="continue traffic after qualification")
    parser.add_argument("--serve", action="store_true", help="keep serving until Ctrl-C")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    run(args)
