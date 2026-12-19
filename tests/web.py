#!/usr/bin/env python3
"""End-to-end integration tests for the aidbg client Web GUI (standalone and MCP companion)."""
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from server_fixture import wait_for_socket


def start_server(server_bin: Path, tmp: Path):
    state_dir = tmp / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    sock = state_dir / "aidbg.sock"
    proc = subprocess.Popen(
        [str(server_bin), "--state-dir", str(state_dir), "--socket", str(sock)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wait_for_socket(proc, sock)
    return proc, sock


def wait_for_web_url(proc: subprocess.Popen, timeout=10.0) -> str:
    deadline = time.monotonic() + timeout
    lines = []
    while time.monotonic() < deadline:
        line = proc.stderr.readline()
        if not line:
            if proc.poll() is not None:
                raise RuntimeError(f"aidbg exited early ({proc.returncode}): {''.join(lines)}")
            time.sleep(0.02)
            continue
        lines.append(line)
        m = re.search(r"http://127\.0\.0\.1:(\d+)", line)
        if m:
            return f"http://127.0.0.1:{m.group(1)}"
    raise TimeoutError(f"web UI did not print listen URL: {''.join(lines)}")


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_req(base: str, method: str, path: str, body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    try:
        with OPENER.open(req, timeout=15) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


class SseClient:
    def __init__(self, base: str):
        host_port = base.removeprefix("http://")
        host, port = host_port.split(":")
        self.conn = http.client.HTTPConnection(host, int(port), timeout=15)
        self.conn.request("GET", "/api/events")
        self.resp = self.conn.getresponse()
        assert self.resp.status == 200, f"SSE status {self.resp.status}"
        self.events = []
        self._stop = False
        self._cond = threading.Condition()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        data_lines = []
        while not self._stop:
            try:
                raw = self.resp.readline()
            except Exception:
                break
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif line == "" and data_lines:
                payload = "\n".join(data_lines)
                data_lines = []
                try:
                    parsed = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                with self._cond:
                    self.events.append(parsed)
                    self._cond.notify_all()

    def wait_for(self, predicate, timeout=8.0):
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for ev in self.events:
                    if predicate(ev):
                        return ev
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"SSE predicate not met; last={self.events[-1] if self.events else None}")
                self._cond.wait(timeout=remaining)

    def close(self):
        self._stop = True
        try:
            self.conn.close()
        except Exception:
            pass


def test_standalone_web(client_bin: Path, server_bin: Path):
    with tempfile.TemporaryDirectory(prefix="aidbg-web-") as d:
        tmp = Path(d)
        server, sock = start_server(server_bin, tmp)
        web = subprocess.Popen(
            [str(client_bin), "web", "--listen", "127.0.0.1:0", "--socket", str(sock)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        sse1 = sse2 = None
        try:
            base = wait_for_web_url(web)

            code, html = http_req(base, "GET", "/")
            assert code == 200 and "aidbg Web Cockpit" in html

            code, body = http_req(base, "GET", "/api/state")
            assert code == 200
            state = json.loads(body)
            assert state["connected"] if "connected" in state else state["connection"]["connected"]
            assert state["writable"] is True
            assert state["mode"] == "web"

            # Open two concurrent SSE watchers (multi-viewer)
            sse1 = SseClient(base)
            sse2 = SseClient(base)
            sse1.wait_for(lambda ev: ev.get("watchers", 0) >= 2)
            sse2.wait_for(lambda ev: ev.get("watchers", 0) >= 2)

            # A stale attach option must be rejected before touching a target.
            code, body = http_req(base, "POST", "/api/attach", {"pid": 0, "pause": True})
            assert code == 400 and "pause" in body, (code, body)

            # A dynamically linked executable starts inside ld.so, which
            # may have source lines when the host has libc debug symbols.
            sleeper = tmp / "stripped-sleep"
            subprocess.run(["cc", "-static", "-s", "-x", "c", "-", "-o", sleeper],
                           input="#include <unistd.h>\nint main(void) { return sleep(30); }\n",
                           text=True, check=True)
            code, body = http_req(base, "POST", "/api/run", {"path": str(sleeper)})
            assert code == 200, body
            run_res = json.loads(body)
            assert run_res["ok"] is True, run_res

            # Both watchers should receive paused target state via SSE
            sse1.wait_for(lambda ev: (ev.get("status") or {}).get("target", {}).get("state") == "paused")
            sse2.wait_for(lambda ev: (ev.get("status") or {}).get("target", {}).get("state") == "paused")

            # Resolve the UI snapshot only after the temporary capture stop ends.
            code, body = http_req(base, "POST", "/api/snapshot", {"context": True})
            assert code == 200, body
            raw = json.loads(body)["reply"]["result"]
            assert raw["symbolStatus"] == "deferred", raw
            code, body = http_req(base, "POST", "/api/snapshot_symbols", {"snapshot_id": raw["snapshotId"]})
            assert code == 200 and json.loads(body)["reply"]["result"]["threads"], body

            # Explicitly request resolution while paused.
            code, body = http_req(base, "POST", "/api/snapshot", {"danger_resolve_symbols_while_paused": True})
            assert code == 200, body
            snap_res = json.loads(body)
            assert snap_res["ok"] is True, snap_res
            assert len(snap_res["reply"]["result"]["threads"]) >= 1

            # Disassemble around PC & step one instruction
            code, body = http_req(base, "POST", "/api/disasm", {"address": "$pc", "raw_bytes": True})
            assert code == 200, body
            disasm_res = json.loads(body)
            assert disasm_res["ok"] is True, disasm_res
            assert any(line["kind"] == "insn" for line in disasm_res["disasm"]["lines"]), disasm_res

            code, body = http_req(base, "POST", "/api/control", {"action": "stepi"})
            assert code == 200, body
            assert json.loads(body)["ok"] is True, body

            # Without line information, next should auto-fallback to nexti.
            code, body = http_req(base, "POST", "/api/control", {"action": "next"})
            assert code == 200, body
            next_res = json.loads(body)
            assert next_res["ok"] is True, next_res
            assert next_res.get("fallback") == "nexti", next_res

            # Run GDB command
            code, body = http_req(base, "POST", "/api/gdb", {"command": "info registers"})
            assert code == 200, body
            assert json.loads(body)["ok"] is True

            # Run TypeScript script compiled on the server via Oxc
            code, body = http_req(base, "POST", "/api/script_run", {
                "src": 'const answer: number = 40 + 2; console.log("web-ts-ok", answer);',
                "result_wait_ms": 15000,
            })
            assert code == 200, body
            ts_res = json.loads(body)
            assert ts_res["ok"] is True, ts_res
            state_after = json.loads(http_req(base, "GET", "/api/state")[1])
            assert any("web-ts-ok" in o["text"] and "42" in o["text"] for o in state_after["outputs"]), state_after["outputs"]
            assert any("web-ts-ok" in (s.get("code") or "") and s["status"] == "completed" for s in state_after["scripts"]), state_after["scripts"]

            # Checking failed before execution. Refresh must preserve the diagnostic and category.
            code, body = http_req(base, "POST", "/api/script_run", {"src": 'm.sym("settings")'})
            assert code == 200, body
            http_req(base, "POST", "/api/refresh")
            refreshed = json.loads(http_req(base, "GET", "/api/state")[1])
            assert any(s["status"] == "compile_error" and 'dbg.requireSymbol("settings")' in (s.get("error") or "")
                       for s in refreshed["scripts"]), refreshed["scripts"]

            # Test ask() + reply_to_ask() round-trip via Web API
            code, body = http_req(base, "POST", "/api/script_run", {
                "src": 'const ans = await dbg.ask({ prompt: "go?" }, 15000); console.log("ask-got:", ans);',
                "result_wait_ms": 0,
            })
            assert code == 200, body
            waiting = None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                _, raw = http_req(base, "POST", "/api/refresh")
                st = json.loads(raw)
                items = (st.get("status") or {}).get("waiting_inputs") or []
                if items:
                    waiting = items[0]
                    assert any(s["status"] == "awaiting_input" for s in st["scripts"]), st["scripts"]
                    break
                time.sleep(0.05)
            assert waiting is not None, "waiting ask() handler did not appear"
            code, body = http_req(base, "POST", "/api/reply_to_ask", {
                "handler": waiting["handler"],
                "data": "yes-from-web",
            })
            assert code == 200 and json.loads(body)["ok"] is True, body
        finally:
            if sse1:
                sse1.close()
            if sse2:
                sse2.close()
            web.terminate()
            server.terminate()
            web.wait(timeout=5)
            server.wait(timeout=5)
    print("PASS: standalone web (multi-watcher SSE, run, snapshot, gdb, ts script, ask/reply_to_ask)")


def test_source_control(client_bin, server_bin):
    with tempfile.TemporaryDirectory(prefix="aidbg-web-source-") as d:
        tmp = Path(d)
        fixture = Path(__file__).parent / "source-step"
        for compiler, name in [("gcc", "probe.c"), ("g++", "multi.cc")]:
            subprocess.run([compiler, "-g", "-O0", str(fixture/name), "-o", str(tmp/name)], check=True)
        server, sock = start_server(server_bin, tmp)
        web = subprocess.Popen([client_bin, "web", "--listen", "127.0.0.1:0", "--socket", sock],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            base = wait_for_web_url(web)
            def post(path, /, **args):
                code, body = http_req(base, "POST", "/api/"+path, args)
                assert code == 200 and json.loads(body)["ok"], body
                return json.loads(body)["reply"]
            def gdb(command):
                return "\n".join(row["value"].get("text","") for row in post("gdb",command=command)["output"])
            post("run",path=str(tmp/"probe.c"))
            for mode in ("on", "step"):
                _, body = http_req(base, "POST", "/api/gdb", {"command": f"set scheduler-locking {mode}"})
                assert "withPauseAll" in body, body
            assert '"off"' in gdb("set scheduler-locking replay; show scheduler-locking")
            assert "contains no code" in gdb("info line probe.c:15")
            assert "15  " in gdb("list probe.c:15")
            gdb("break probe.c:15; clear probe.c:16")
            gdb("hbreak probe.c:16; clear probe.c:16")
            gdb("tbreak probe.c:16; continue")
            end = time.monotonic()+3
            while "probe.c:16" not in gdb("bt 1"):
                assert time.monotonic()<end, "tbreak missed"
                time.sleep(.01)
            # Bare line numbers use the selected frame's file. At exec
            # that can still be the dynamic loader's assembly source.
            gdb("break 17; clear probe.c:17")
            assert "Breakpoints:" not in gdb("info breakpoints")
            assert "probe.c:17" in gdb("next")
            assert "probe.c:20" in gdb("until 20")
            assert "probe.c:7" in gdb("step")
            post("script_run",src="await dbg.kill();")
            post("run",path=str(tmp/"multi.cc"))
            assert "2 locations" in gdb("break multi.cc:2")
            status = gdb("info breakpoints")
            group = re.search(r"#(\d+)\.1 ",status)[1]
            assert f"#{group}.2 " in status, status
            assert gdb(f"disable {group}; info breakpoints").count("disabled")==2
            gdb(f"enable {group}; clear multi.cc:2")
            assert "Breakpoints:" not in gdb("info breakpoints")
            post("script_run",src="await dbg.kill();")
        finally:
            web.terminate()
            server.terminate()
            web.wait(timeout=5)
            server.wait(timeout=5)
    print("PASS: web source stepping and grouped line breakpoints")


def test_readonly_and_token(client_bin: Path, server_bin: Path):
    with tempfile.TemporaryDirectory(prefix="aidbg-web-auth-") as d:
        tmp = Path(d)
        server, sock = start_server(server_bin, tmp)

        # Read-only mode
        ro = subprocess.Popen(
            [str(client_bin), "web", "--listen", "127.0.0.1:0", "--socket", str(sock), "--readonly"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        # Token-protected mode
        tok = subprocess.Popen(
            [str(client_bin), "web", "--listen", "127.0.0.1:0", "--socket", str(sock), "--token", "secret42"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ro_base = wait_for_web_url(ro)
            code, _ = http_req(ro_base, "POST", "/api/gdb", {"command": "info regs"})
            assert code == 403, f"expected 403 in readonly mode, got {code}"
            code, _ = http_req(ro_base, "POST", "/api/refresh")
            assert code == 200, f"expected 200 on refresh in readonly mode, got {code}"

            tok_base = wait_for_web_url(tok)
            code, _ = http_req(tok_base, "POST", "/api/gdb", {"command": "info regs"})
            assert code == 401, f"expected 401 without token, got {code}"
            code, _ = http_req(
                tok_base,
                "POST",
                "/api/run",
                {"path": "/bin/sleep", "arg": ["10"], "pause": True},
                headers={"X-Aidbg-Token": "secret42"},
            )
            assert code == 200, f"expected 200 with valid token, got {code}"
        finally:
            ro.terminate()
            tok.terminate()
            server.terminate()
            ro.wait(timeout=5)
            tok.wait(timeout=5)
            server.wait(timeout=5)
    print("PASS: readonly and token auth enforcement")


def test_mcp_companion(client_bin: Path, server_bin: Path):
    with tempfile.TemporaryDirectory(prefix="aidbg-mcp-web-") as d:
        tmp = Path(d)
        server, sock = start_server(server_bin, tmp)
        mcp = subprocess.Popen(
            [str(client_bin), "mcp", "--web", "127.0.0.1:0", "--audit-log", str(tmp / "web.jsonl")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            base = wait_for_web_url(mcp)

            def rpc(msg_id, method, params=None):
                req = {"jsonrpc": "2.0", "id": msg_id, "method": method}
                if params is not None:
                    req["params"] = params
                mcp.stdin.write(json.dumps(req) + "\n")
                mcp.stdin.flush()
                line = mcp.stdout.readline()
                assert line, "MCP stdout closed unexpectedly"
                return json.loads(line)

            init = rpc(1, "initialize", {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "web-test", "version": "1.0"},
            })
            assert "result" in init, init
            mcp.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            mcp.stdin.flush()

            res = rpc(2, "tools/call", {"name": "connect", "arguments": {"socket": str(sock)}})
            assert not res["result"].get("isError"), res

            res = rpc(3, "tools/call", {"name": "run", "arguments": {"path": "/bin/sleep", "arg": ["30"]}})
            assert not res["result"].get("isError"), res

            res = rpc(4, "tools/call", {
                "name": "script_run",
                "arguments": {"src": 'console.log("mcp-seen-by-web");'},
            })
            assert not res["result"].get("isError"), res
            mcp_text = "\n".join(b.get("text", "") for b in res["result"]["content"])
            assert "mcp-seen-by-web" in mcp_text, f"MCP did not receive its own output: {mcp_text}"

            code, body = http_req(base, "GET", "/api/state")
            assert code == 200
            st = json.loads(body)
            assert st["mode"] == "mcp"
            assert st["connection"]["connected"] is True
            assert (st.get("status") or {}).get("target", {}).get("state") == "paused"
            mcp_entries = [e for e in st["timeline"] if e["source"] == "mcp"]
            assert any(e["tool"] == "script_run" and "mcp-seen-by-web" in (e.get("code") or "") for e in mcp_entries), mcp_entries
            assert any("mcp-seen-by-web" in o["text"] for o in st["outputs"]), st["outputs"]
            code, body = http_req(base, "POST", "/api/gdb", {"command":"info registers"})
            assert code == 200 and json.loads(body)["ok"], body
        finally:
            mcp.stdin.close()
            try:
                mcp.wait(timeout=8)
            finally:
                if mcp.poll() is None:
                    mcp.kill()
                    mcp.wait(timeout=5)
                server.terminate()
                server.wait(timeout=5)
        audit = [json.loads(line) for line in (tmp / "web.jsonl").read_text().splitlines()]
        calls = [r["data"] for r in audit if r["kind"]=="web_call"]
        assert len(calls)==1 and calls[0]["path"]=="/api/gdb", calls
        entries = {r["kind"]:r["data"] for r in audit if isinstance(r["data"],dict) and r["data"].get("call")==calls[0]["call"]}
        assert entries["web_args"]["arguments"]["command"]=="info registers"
        assert entries["web_result"]["http_status"]==200 and "raw_reply" in entries
        assert audit[-1]["kind"]=="end"
    print("PASS: mcp --web companion (zero stdio pollution, MCP output intact, live timeline tap)")


def main():
    bin_dir = Path(os.environ.get("AIDBG_TEST_BIN_DIR", "target/debug"))
    client_bin = bin_dir / "aidbg"
    server_bin = bin_dir / "aidbg-server"
    assert client_bin.exists(), f"missing {client_bin}"
    assert server_bin.exists(), f"missing {server_bin}"
    test_standalone_web(client_bin, server_bin)
    test_source_control(client_bin, server_bin)
    test_readonly_and_token(client_bin, server_bin)
    test_mcp_companion(client_bin, server_bin)


if __name__ == "__main__":
    main()
