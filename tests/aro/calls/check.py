"""Run only on the disposable fixture built from ../fixture.cc."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


def check_trace(log, text):
    # The temporary pathname buffer may have the same VA before mmap.
    # Restrict comparisons to the actual lifetime of the shared page.
    match = re.search(r'target=(0x[\da-f]+) size=(\d+)', text)
    assert match, text
    addr, size = int(match[1], 16), int(match[2])
    phase = log.split('ARO_FRAME_ON', 1)[1].split('ARO_FRAME_OFF', 1)
    assert len(phase) == 2
    local, rest = phase[0].split('ARO_SCAN_ON', 1)
    scan, rest = rest.split('ARO_ASYNC_ON', 1)
    worker, rest = rest.split('ARO_SCOPE_ON', 1)
    scopes, rest = rest.split('ARO_GLOBAL_ON', 1)
    globals_section, drain = rest.split('ARO_DRAIN_ON', 1)
    for section, expected, calls, label in [
        (local, [], 4, "locals"), (scan, [5488, 5488], 1, "scan"),
        (worker, [], 4, "async"), (scopes, [], 3, "scopes"),
        (globals_section, [4, 4], 4, "globals"), (drain, [], 1, "drain")
    ]:
        reads, writes = [], []
        backup = None
        for line in section.splitlines():
            memory = re.match(r'ptrace\(PTRACE_(?:PEEK|POKE)(?:DATA|TEXT), \d+, (0x[\da-f]+),', line)
            if memory:
                word = int(memory[1], 16)
                assert word + 8 <= addr or word >= addr + size, line
            if not line.startswith('process_vm_'):
                continue
            spans = re.findall(r'iov_base=(0x[\da-f]+), iov_len=(\d+)', line)
            assert len(spans) == 1, line
            start, length = int(spans[0][0], 16), int(spans[0][1])
            assert start + length <= addr or start >= addr + size, line
            if line.startswith('process_vm_readv'):
                if length == 8 and os.uname().machine == "x86_64":
                    assert backup is None, line
                    backup = start
                else:
                    reads.append(length)
            else:
                # On the original stack the engine first saves exactly the
                # return slot for rollback if register setup or resume fails.
                assert backup == start and length == 8, line
                backup = None
                writes.append(length)
        assert backup is None
        assert reads == expected, reads
        # On x86-64 the engine pushes one return address per call.
        assert writes == ([8] * calls if os.uname().machine == "x86_64" else []), writes
        print(f"  {label}: shared payload transfers=0 reads={reads} writes={writes}")


def run(binary, fixture, deny, backend, trace):
    env = dict(os.environ, AIDBG_MVP_DENY=deny)
    print(f"deny={deny or '-'} expected={backend}", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "calls.trace"
        cmd = [binary, fixture, backend]
        if trace:
            cmd = ["strace", "-qq", "-s", "32", "-o", log,
                   "-e", "trace=write,writev,ptrace,process_vm_readv,process_vm_writev", *cmd]
        result = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=30, text=True)
        print(result.stdout, end="", flush=True)
        if result.returncode:
            raise SystemExit(f"call experiment exited with status {result.returncode}")
        if trace and backend != "none":
            check_trace(log.read_text(), result.stdout)


def matrix(binary, fixture, trace):
    for faults, expected in [("", "memfd"), ("memfd", "shm"), ("procfd", "shm"),
                             ("map", "shm"), ("memfd,shm", "none")]:
        run(binary, fixture, faults, expected, trace)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("fixture")
    parser.add_argument("--trace",action="store_true")
    args = parser.parse_args()
    matrix(args.binary, args.fixture, args.trace)
