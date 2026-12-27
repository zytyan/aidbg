"""Build the embedded Aro -> Cranelift -> VM benchmark outside the product workspace."""
import argparse
import contextlib
import hashlib
import io
import os
import platform
import shutil
import subprocess

from pathlib import Path
from run import here, root, patch

work = root / "target/aro-pipeline"
manifest = here / "pipeline/Cargo.toml"
fixture = work / "fixture"
arches = ("x86_64", "aarch64")


def prepare():
    work.mkdir(exist_ok=True, parents=True)
    os.environ.update(ZIG_GLOBAL_CACHE_DIR=str(root / "target/aro-cache"),
                      ZIG_LOCAL_CACHE_DIR=str(work / "zig"),
                      CARGO_TARGET_DIR=str(work / "cargo"))
    if subprocess.check_output(["zig", "version"], text=True).strip() != "0.15.2":
        raise SystemExit("Zig 0.15.2 required")
    lib = Path(shutil.which("zig")).resolve().parent / "lib/compiler/aro"
    src = work / "aro"
    shutil.copytree(lib, src, dirs_exist_ok=True)
    with contextlib.redirect_stdout(io.StringIO()):
        patch(src)
    subprocess.run(["g++", "-std=c++17", "-gdwarf-5", "-O0", here / "fixture.cc",
                    "-o", fixture], check=True)


def library(arch):
    out = work / arch
    out.mkdir(exist_ok=True)
    # Zig gives its archive members random temporary names. Cache by inputs
    # to avoid re-linking all of Cranelift on every benchmark invocation.
    inputs = [Path(__file__), here / "library.zig", here / "main.zig",
              *sorted((work / "aro").rglob("*.zig"))]
    digest = hashlib.sha256(arch.encode())
    for path in inputs:
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    stamp = out / "sources.sha256"
    archive = out / "libaro.a"
    if stamp.exists() and archive.exists() and stamp.read_text() == digest.hexdigest():
        return
    stage = out / "stage"
    stage.mkdir(exist_ok=True)
    subprocess.run(["zig", "build-lib", "-O", "ReleaseSafe", "-fstrip", "-lc", "-fPIC",
                    "-target", arch + "-linux-musl", "--dep", "aro",
                    f"-Mroot={here / 'library.zig'}", f"-Maro={work / 'aro/aro.zig'}",
                    f"-femit-bin={stage}/libaro.a"], cwd=work, check=True)
    (stage / "libaro.a").replace(archive)
    stamp.write_text(digest.hexdigest())


def build(arch):
    library(arch)
    target = arch + "-unknown-linux-musl"
    subprocess.run(["cargo", "build", "--locked", "--release", "--target", target,
                    "--manifest-path", manifest], cwd=root, check=True,
                   env=dict(os.environ, ARO_LIB_DIR=str(work / arch)))
    binary = work / "cargo" / target / "release/aro-pipeline"
    print(f"{arch} {binary.stat().st_size} bytes  {binary}", flush=True)
    return binary


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--both", action="store_true", help="also cross-compile the other musl binary")
    args.add_argument("--build-only", action="store_true")
    opt = args.parse_args()
    prepare()
    host = platform.machine()
    if host not in arches:
        raise SystemExit("Requires Linux x86-64 or AArch64")
    binary = build(host)
    if opt.both:
        build(next(arch for arch in arches if arch != host))
    if not opt.build_only:
        subprocess.run([binary, fixture, here / "pipeline/ports.c"], check=True)
