"""Private traffic and acceptance criteria. Never copy this module into a kit."""
from collections import Counter
from contextlib import ExitStack
from http.client import HTTPConnection
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def connect(port):
    return socket.create_connection(("127.0.0.1", port), timeout=4)


def http(port, path):
    client = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("GET", path)
        response = client.getresponse()
        return response.status, response.read().decode(), response.getheader("X-Cache")
    finally:
        client.close()


def deploy(directory, revision):
    pending = directory / "next"
    pending.write_text(revision)
    pending.replace(directory / "revision")


def balance(lab):
    def sample():
        result = Counter()
        for _ in range(24):
            status, body, _ = http(lab.front, "/catalog")
            require(status == 200, status)
            result[body.split()[0]] += 1
        return dict(result)

    before = sample()
    require(set(before) == set("ABC"), before)
    deploy(lab.root / "C", "maintenance")
    sample()
    require(" 503," in (lab.root / "logs/access.log").read_text(), "no failed upstream attempt")
    deploy(lab.root / "C", "v1")
    time.sleep(2.2)
    sample()  # allow effective weights to recover before measuring a full cycle
    while True:
        for name, port in lab.origins.items():
            require(http(port, "/catalog")[:2] == (200, name + " v1"), name)
        after = sample()
        lab.log(f"catalog, last 24 requests {after}")
        expected = {"A": 12, "B": 12} if lab.fault else before
        require(after == expected, (before, after, expected))
        yield


def cache(lab):
    paths = ["/catalog/" + str(i) for i in (14, 35, 67)]
    for path in paths:
        require(http(lab.front, path) == (200, "A v1", "MISS"), path)
    time.sleep(3.1)
    for path in paths:
        result = http(lab.front, path)
        require(result == (200, "A v1", "REVALIDATED"), result)
    deploy(lab.root / "A", "v2")
    time.sleep(3.1)
    while True:
        for path in paths:
            status, body, state = http(lab.front, path)
            lab.log(f"{path} {status} {body} {state}")
            require(status == 200 and body == ("A v1" if lab.fault else "A v2"), body)
        require(http(lab.front, "/catalog/81")[:2] == (200, "A v2"), "new object")
        yield


def open_burst(port, sockets, n):
    for _ in range(n):
        conn = sockets.enter_context(connect(port))
        conn.sendall(b"version\r\n")


def preheat(lab):
    # Accumulate a listen backlog before handing out the target. Keep accept and
    # workers on one CPU for this burst only. Restore affinity before probing.
    proc = lab.mc_process
    affinity = os.sched_getaffinity(proc.pid)
    tids = [int(t.name) for t in Path(f"/proc/{proc.pid}/task").iterdir()]
    with ExitStack() as sockets:
        try:
            for tid in tids:
                os.sched_setaffinity(tid, {min(affinity)})
                if Path(f"/proc/{tid}/comm").read_text().strip() == "mc-worker":
                    os.setpriority(os.PRIO_PROCESS, tid, 15)
            proc.send_signal(signal.SIGSTOP)
            _, status = os.waitpid(proc.pid, os.WUNTRACED)
            require(os.WIFSTOPPED(status), status)
            open_burst(lab.port, sockets, 128)
        finally:
            proc.send_signal(signal.SIGCONT)
            time.sleep(.15)
            for tid in tids:
                os.sched_setaffinity(tid, affinity)


def arrivals(lab):
    while True:
        with ExitStack() as sockets:
            clients = [sockets.enter_context(connect(lab.port)) for _ in range(16)]
            for client in clients:
                client.sendall(b"version\r\n")
            time.sleep(.2)
            ready = select.select(clients, [], [], 0)[0]
            stuck = [s for s in clients if s not in ready]
            for s in ready:
                require(s.recv(128).startswith(b"VERSION "), "client closed")
            # Space notifications for the same worker so the measurement itself
            # does not accumulate another backlog on each cycle.
            for _ in range(18):
                open_burst(lab.port, sockets, 8)
                time.sleep(.005)
            time.sleep(.2)
            resumed = [s for s in select.select(stuck, [], [], 0)[0]
                       if s.recv(128).startswith(b"VERSION ")]
            lab.log(f"16 connections, pending={len(stuck)} resumed={len(resumed)}")
            require(bool(stuck) == lab.fault and len(resumed) == len(stuck), "dispatch")
        yield


def pipeline(lab):
    with connect(lab.port) as client:
        while True:
            client.sendall(b"version\r\n" * 9)
            time.sleep(.15)
            data = client.recv(4096)
            while select.select([client], [], [], .03)[0]:
                more = client.recv(4096)
                require(more, "closed")
                data += more
            first = data.count(b"VERSION ")
            client.sendall(b"version\r\n")
            while data.count(b"VERSION ") < 10:
                more = client.recv(4096)
                require(more, "closed")
                data += more
            lab.log(f"batch=9 received={first}, after next command={data.count(b'VERSION ')}")
            require(first == (5 if lab.fault else 9), first)
            yield


def command(client, reader, request):
    client.sendall(request + b"\r\n")
    return reader.readline().strip()


def memory(lab):
    with connect(lab.port) as client, client.makefile("rb") as reader:
        def cmd(data):
            return command(client, reader, data)
        payload = b"set frame 0 60 50000\r\n" + b"x" * 50000
        require(cmd(b"set preview 0 120 1\r\n1") == b"STORED", "preview")
        count = 0
        while True:
            require(cmd(b"set marker 0 60 1\r\n1") == b"STORED", "small object")
            # Keep the renewal path observable even after frame allocation fails.
            require(cmd(b"touch preview 120") == b"TOUCHED", "small object renewal")
            for _ in range(400 if not count else 10):
                reply = cmd(payload)
                if reply != b"STORED":
                    break
                require(cmd(b"touch frame 120") == b"TOUCHED", "touch")
                require(cmd(b"delete frame") == b"DELETED", "delete")
                count += 1
            lab.log(f"completed frame cycles={count}, last set={reply.decode()}")
            expected = b"SERVER_ERROR out of memory storing object" if lab.fault else b"STORED"
            require(count > 100 and reply == expected, (count, reply))
            yield


def expire(lab):
    with connect(lab.port) as client, client.makefile("rb") as reader:
        def cmd(data):
            return command(client, reader, data)
        while True:
            for key in (b"job", b"ref"):
                require(cmd(b"set " + key + b" 0 30 1\r\n1") == b"STORED", key)
            require(cmd(b"touch job 30") == b"TOUCHED", "touch")
            hits = []
            for key in (b"job", b"ref"):
                line = cmd(b"get " + key)
                if line.startswith(b"VALUE "):
                    require(reader.readline() == b"1\r\n" and reader.readline() == b"END\r\n", key)
                    hits.append(key.decode())
                else:
                    require(line == b"END", line)
            lab.log(f"set job/ref, touch job 30, hits={hits}")
            require(hits == (["ref"] if lab.fault else ["job", "ref"]), hits)
            yield


def inventory(lab):
    while True:
        with (lab.root / "logs/writer.log").open("a") as log:
            subprocess.run([sys.executable, "writer.py", *map(str, lab.shards)], cwd=lab.root,
                           stdout=log, timeout=5, check=True)
        for site, region, sku in [("east", "east", 17), ("west", "pacific", 42)]:
            path = f"/{site}?site={site}&region={region}&id={sku}"
            status, body, _ = http(lab.front, path)
            lab.log(f"{path} {status}")
            if lab.fault and site == "west":
                require(status == 404, status)
            else:
                require((status, body) == (200, f"{site}/{sku}"), (status, body))
        yield
