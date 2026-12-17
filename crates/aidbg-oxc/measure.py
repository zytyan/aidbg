"""Build the same native release server in two configurations, without altering its manifest."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import sys

root = Path(__file__).resolve().parents[2]
musl = "--musl" in sys.argv
triple = "x86_64-unknown-linux-musl" if musl else ""
out = root / "artifacts/oxc-trial" / triple
out.mkdir(exist_ok=True, parents=True)
os.environ["ZIG_GLOBAL_CACHE_DIR"] = str(root / "artifacts/oxc-trial/zig-cache")


def measure(directory, backend, target):
    flags = ["--offline", "-p", "aidbg-server"]
    if triple:
        flags.extend(["--target", triple])
    subprocess.run(["cargo", "build", "--release", "--target-dir", target, *flags], cwd=directory, check=True)
    deps = subprocess.check_output(["cargo", "tree", "--edges", "normal", *flags], cwd=directory, text=True)
    assert ("tsrs_api v" in deps) == (backend == "tsrs")
    assert ("oxc_parser v" in deps) == (backend == "oxc")
    path = out / ("aidbg-server-" + backend)
    shutil.copy2(target / triple / "release/aidbg-server", path)
    (out / (backend + ".tree")).write_text(deps)
    archive = path.with_suffix(".tar.gz")
    with archive.open("wb") as dest:
        subprocess.run(["tar", "-czf", "-", "-C", target / triple / "release", "aidbg-server"], stdout=dest, check=True)
    print(backend, path.stat().st_size, "bytes,", archive.stat().st_size, "bytes tar.gz", flush=True)
    return path.stat().st_size


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        trial = Path(tmp)
        for name in ["Cargo.lock", "Cargo.toml"]:
            shutil.copy2(root / name, trial)
        for name in ["crates", "docs"]:
            shutil.copytree(root / name, trial / name)
        manifest = trial / "crates/aidbg-server/Cargo.toml"
        original = manifest.read_text()
        replaced = original.replace('aidbg-oxc={path="../aidbg-oxc"}',
                                    'aidbg-oxc={package="aidbg-ts",path="../aidbg-ts"}')
        assert original != replaced
        manifest.write_text(replaced)
        baseline = measure(trial, "tsrs", root / "target")
    current = measure(root, "oxc", out / "target")
    print(f"delta {current - baseline:+} bytes ({current / baseline - 1:+.1%})")
