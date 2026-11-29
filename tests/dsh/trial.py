"""Run one official headless dsh against an isolated aidbg/libuv workspace."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("bin", "fixture", "output", "dsh"):
        p.add_argument("--" + key, type=lambda v: Path(v).resolve(), required=True)
    p.add_argument("--mode", choices=["none", "low", "high"], required=True)
    p.add_argument("--commit", required=True)
    a = p.parse_args()
    a.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    key = sys.stdin.readline().strip()
    if not key:
        raise ValueError("supply the API key on stdin")
    with tempfile.TemporaryDirectory(dir=a.output, prefix="private-") as tmp:
        base = Path(tmp)
        work = base / "workspace"
        work.mkdir()
        for name in ("service", "libuv.so.1"):
            shutil.copy2(a.fixture / name, work / name)
        server = a.bin / "aidbg-server"
        client = a.bin / "aidbg"
        for binary in (client, server):
            version = subprocess.check_output([binary, "--version"], text=True).strip()
            if a.commit not in version:
                raise RuntimeError(f"expected {a.commit} in {version}")
        sock_dir = tempfile.TemporaryDirectory(prefix="aidbg-dsh-sock-")
        sock = Path(sock_dir.name) / "s"
        daemon = subprocess.Popen(
            [server, "--socket", sock, "--state-dir", base / "state"]
        )
        try:
            for _ in range(300):
                if sock.exists():
                    break
                if daemon.poll() is not None:
                    raise RuntimeError("debugger startup failed")
                time.sleep(0.05)
            else:
                raise TimeoutError("debugger startup timed out")
            patch = base / "bench.yml"
            patch.write_text(f"""- id: agent-default-model
  config:
    provider: deepseek-official
    model: deepseek-flash
    reasoningEffort: {json.dumps("off" if a.mode == "none" else a.mode)}
- id: session-log-deepseek
  config:
    enabled: false
- insert:
    - id: bench-aidbg
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: aidbg
        transport: stdio
        command: {json.dumps(str(client))}
        args: [mcp]
        failOnStartupError: true
""")
            prompt = (a.fixture / "task.txt").read_text() + (
                f"\n只用 aidbg MCP 调试这个独立题包，首先 connect 到 {sock}，"
                f"被测程序绝对路径为 {work / 'service'}。可调用 docs 查帮助。"
                "请分别观察 A 和 B，报告证据支持的诊断，结束时给出中文答复。"
            )
            env = {
                **os.environ,
                "DSH_HOME": str(base / "dsh"),
                "DEEPSEEK_API_KEY": key,
                "DEEPSEEK_BASE_URL": "https://api.deepseek.com/anthropic",
                "DSH_METER_MODE": a.mode,
                "DSH_METER_LOG": str(a.output / "usage.jsonl"),
                "NODE_OPTIONS": "--import="
                + (Path(__file__).parent / "meter.mjs").resolve().as_uri(),
                "DEBUGINFOD_URLS": "",
            }
            # Keep stderr private: dsh streams provider reasoning here. Surface startup diagnostics only.
            meta = {
                "start": datetime.now(timezone.utc).isoformat(),
                "commit": a.commit,
                "mode": a.mode,
                "arch": platform.machine(),
                "kernel": platform.release(),
                "node": subprocess.check_output(["node", "-v"], text=True).strip(),
                "dsh": json.loads(
                    (a.dsh.resolve().parents[1] / "package.json").read_text()
                )["version"],
                "sha256": {
                    x.name: hashlib.file_digest(x.open("rb"), "sha256").hexdigest()
                    for x in [client, server, work / "service", work / "libuv.so.1"]
                },
            }
            with (
                (a.output / "answer.txt").open("w") as out,
                (base / "stderr").open("w") as err,
            ):
                proc = subprocess.run(
                    [a.dsh, "headless", "--patch", patch, prompt],
                    cwd=work,
                    check=False,
                    env=env,
                    stdout=out,
                    stderr=err,
                )
            meta.update(
                end=datetime.now(timezone.utc).isoformat(), exit=proc.returncode
            )
            (a.output / "meta.json").write_text(json.dumps(meta, indent=2))
            if proc.returncode:
                diagnostics = (
                    (base / "stderr")
                    .read_text(errors="replace")
                    .split("dsh: reasoning:")[0]
                )
                print(diagnostics.replace(key, "[redacted]")[-4000:], file=sys.stderr)
                raise SystemExit(proc.returncode)
        finally:
            daemon.terminate()
            daemon.wait(timeout=15)
            sock_dir.cleanup()
            for entry in Path("/proc").iterdir():
                if not entry.name.isdecimal():
                    continue
                try:
                    fd = os.pidfd_open(int(entry.name))
                    try:
                        if (entry / "exe").readlink() == work / "service":
                            signal.pidfd_send_signal(fd, signal.SIGKILL)
                    finally:
                        os.close(fd)
                except (OSError, ProcessLookupError):
                    pass


if __name__ == "__main__":
    main()
