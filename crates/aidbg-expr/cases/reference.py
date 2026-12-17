"""Capture native GDB results only for the curated, local test fixtures."""
from pathlib import Path
import os
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix="aidbg-expr-") as directory:
    for lang, compiler, standard, ext, stop in [
        ("c", "gcc", "c11", "c", "checkpoint"),
        ("cpp", "g++", "c++17", "cc", "lab::Derived::checkpoint"),
    ]:
        exe = Path(directory) / lang
        flags = ["-fkeep-inline-functions"] if lang == "cpp" else []
        subprocess.run([compiler, "-std=" + standard, "-O0", "-g", "-fno-omit-frame-pointer", "-no-pie",
                        *flags, HERE / ("fixture." + ext), "-o", exe], check=True, timeout=30)
        subprocess.run(["gdb", "-q", "-nx", "-batch", "-iex", "set auto-load off",
                        "-ex", "set disable-randomization off", "-ex", "set pagination off",
                        "-ex", "set confirm off", "-ex", "break " + stop, "-ex", "run",
                        "-x", str(HERE / "verify_gdb.py"), str(exe)], cwd=directory,
                       env={**os.environ, "LC_ALL": "C", "DEBUGINFOD_URLS": "",
                            "EXPR_CASES": str(HERE / (lang + ".tsv"))}, timeout=30, check=True)
