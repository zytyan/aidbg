"""One out-of-process progress monitor for the disposable lab services (Linux)."""
import json
import os
import select
import socket
import sys
import threading
import time

clock = time.monotonic
TICK, WARN, LIMIT = .1, .5, 3.0


def probe(stream, protocol, state):
    request = (b"version\r\n" if protocol == "mc" else
               b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
    expected = b"VERSION " if protocol == "mc" else b"HTTP/1.1 204 "
    with stream, stream.makefile("rb") as reader:
        while True:
            stream.sendall(request)
            if not reader.readline().startswith(expected):
                return
            if protocol == "http":
                while reader.readline().strip():
                    pass
            now = clock()
            state["peak"] = max(state["peak"], now - state["last"])
            state["last"] = now
            time.sleep(TICK)


def main():
    processes, sockets, startup = json.loads(sys.argv[1])
    identities = {os.pidfd_open(pid): name for name, pid in processes.items()}
    states = {}
    start = clock()
    for name, (protocol, fd) in sockets.items():
        state = states[name] = dict(last=start, peak=0, warned=False)
        stream = socket.socket(fileno=fd)
        stream.settimeout(None)
        threading.Thread(target=probe, args=(stream, protocol, state), daemon=True).start()

    finish = None
    while True:
        ready = select.select(list(identities) + ([] if finish else [0]), [], [], .025)[0]
        now = clock()
        for fd in ready:
            if fd in identities:
                sys.exit(f"FAIL {identities[fd]} exited")
            finish = now
        for name, state in states.items():
            gap = now - state["last"]
            if gap >= LIMIT or state["peak"] >= LIMIT:
                sys.exit(f"FAIL {name} no progress for {max(gap, state['peak']):.3f}s")
            if gap >= WARN and not state["warned"]:
                print(f"WARN +{now-start:.3f}s {name} gap={gap:.3f}s", flush=True)
            state["warned"] = gap >= WARN
        if startup is not None and all(s["last"] > start for s in states.values()):
            os.write(startup, b"1")
            os.close(startup)
            startup = None
        if finish and all(s["last"] > finish for s in states.values()):
            print("PASS max response gaps (s)", {k: round(s["peak"], 3) for k, s in states.items()})
            return


if __name__ == "__main__":
    main()
