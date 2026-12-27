"""Build and run the shared-local and live target-call experiment."""
import argparse
import os
import platform
import subprocess

from benchmark import arches, here, library, prepare, root, work
from calls import check


def build(arch):
    library(arch)
    target = arch + "-unknown-linux-musl"
    out = work / "call-build"
    subprocess.run(["cargo", "build", "--locked", "--target", target,
                    "--manifest-path", here / "calls/Cargo.toml"], cwd=root, check=True,
                   env=dict(os.environ, ARO_LIB_DIR=str(work / arch), CARGO_TARGET_DIR=str(out)))
    binary = out / target / "debug/aro-calls"
    print(binary, flush=True)
    return binary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--both", action="store_true", help="also cross-compile the other musl binary")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--matrix", action="store_true", help="run all five backend cases")
    parser.add_argument("--trace", action="store_true", help="check process_vm transfers via strace")
    args = parser.parse_args()
    host = platform.machine()
    if host not in arches:
        raise SystemExit("Requires Linux x86-64 or AArch64")
    prepare()
    fixture = work / "call-fixture"
    subprocess.run(["g++", "-pthread", "-std=c++17", "-gdwarf-5", "-O0", "-DARO_CALLS",
                    here / "fixture.cc", "-o", fixture], check=True)
    binary = build(host)
    if args.both:
        build(next(arch for arch in arches if arch != host))
    if not args.build_only:
        if args.matrix:
            check.matrix(binary, fixture, args.trace)
        else:
            check.run(binary, fixture, os.environ.get("AIDBG_MVP_DENY", ""), "auto", args.trace)
