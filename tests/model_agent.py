#!/usr/bin/env python3
"""Run independent DeepSeek tool-calling trials against a paused libuv fixture."""

import argparse
import hashlib
import http.client
import json
import os
import platform
import re
import shlex
import signal
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from session import Client, logs

COMMAND = re.compile(
    r"bt|thread apply all bt|info (?:threads|locals|args)|frame(?: [0-9]+)?|up|down|p(?:type)? [A-Za-z_][A-Za-z_0-9]*"
)
DESCRIPTION = "Inspect the paused target with aidbg. One command: bt, thread apply all bt, info threads, info locals, info args, frame [index], up, down, p NAME or ptype NAME."
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "gdb",
            "description": DESCRIPTION,
            "parameters": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"],
            },
        },
    }
]
TRACE_TOOL = {
    "type": "function",
    "function": {
        "name": "trace_api",
        "description": "Relaunch service A or B from exec. Trace entry to the named public libuv functions, recording ABI argument registers as hex and the result of a bounded wait. Addresses are comparable within one run. Can also request names of driver globals to resolve.",
        "parameters": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["A", "B"]},
                "functions": {"type": "array", "items": {"type": "string"}},
                "globals": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["mode", "functions"],
        },
    },
}


class FixtureRuns:
    def __init__(self, client, executable, cleanup):
        self.client = client
        self.executable = executable
        self.cleanup = cleanup

    def launch(self, mode, pause):
        reply = self.client.tool(
            "run", path=str(self.executable), arg=[mode], pause=pause
        )
        pid = reply["result"]["pid"]
        fd = os.pidfd_open(pid)
        self.cleanup.callback(self.terminate, fd)
        return pid

    @staticmethod
    def terminate(fd):
        try:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            os.close(fd)


def trace_api(client, fixtures, arguments):
    mode, functions = arguments["mode"], arguments["functions"]
    names = arguments.get("globals", [])
    if (
        mode not in ("A", "B")
        or not isinstance(functions, list)
        or not 1 <= len(functions) <= 20
        or not all(
            isinstance(v, str) and re.fullmatch(r"uv_[A-Za-z0-9_]{1,80}", v)
            for v in functions
        )
        or not isinstance(names, list)
        or len(names) > 8
        or not all(
            isinstance(v, str) and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,80}", v)
            for v in names
        )
    ):
        raise ValueError(
            "Expected A or B, 1-20 public uv_ function names and up to 8 global identifiers"
        )
    fixtures.launch(mode, True)
    src = """
        import type {X86Registers, ARM64Registers} from "aidbg";
        const calls:{name:string,args:string[]}[] = [];
        const globals:Record<string,string | null> = {};
        for (const name of GLOBALS) {
            const symbol = await dbg.getSymbol(name);
            globals[name] = symbol ? "0x"+symbol.address.toString(16) : null;
        }
        for (const name of FUNCTIONS) {
            dbg.pendingBreakpoint(name, hit => {
                if (calls.length < 128) {
                    const r = hit.thread.registers;
                    const x = r as X86Registers, a = r as ARM64Registers;
                    const args = dbg.arch === "x86_64" ? [x.rdi,x.rsi,x.rdx,x.rcx] : [a.x0,a.x1,a.x2,a.x3];
                    calls.push({name,args:args.map(v=>"0x"+v.toString(16))});
                }
                hit.continue();
            },{module:"libuv.so.1"});
        }
        dbg.resumeAll();
        const end = await dbg.waitExit(1200);
        if (end.kind === "timeout") await dbg.pauseAll();
        console.log(dbg.stringify({globals,calls,end:end.kind}));
    """.replace("GLOBALS", json.dumps(names)).replace(
        "FUNCTIONS", json.dumps(functions)
    )
    reply = client.tool("script_run", src=src, wait_ms=8000)
    values = logs(reply)
    if not values:
        raise RuntimeError(
            "trace adapter failed: "
            + str(reply.get("result"))
            + str(reply.get("output"))[:500]
        )
    return values[-1][0]


PROMPTS = {
    "lifecycle": "Service B prints ready and never exits. Service A is the normal control. Diagnose the lifecycle difference from startup using aidbg. Cite concrete observed API calls and object addresses from each run and distinguish the two handle lifecycles. Use executable evidence. Answer in English.",
    "tool": "Read the selected thread ID and select frame 1. Report the selected thread and frame in JSON with integer keys tid and frame.",
    "diagnosis": "Service B printed ready and has not exited. You are attached late. Identify the wait primitive, library and recoverable call chain using debugger evidence. Distinguish what this snapshot proves from hypotheses. Answer in English.",
}


def completion(key, model, effort, messages, tools):
    if key is None:
        print(
            json.dumps(
                {"request": {"messages": messages, "effort": effort, "tools": tools}}
            ),
            flush=True,
        )
        return json.loads(input())
    conn = http.client.HTTPSConnection("api.deepseek.com", timeout=120)
    try:
        conn.request(
            "POST",
            "/chat/completions",
            json.dumps(
                {
                    "model": model,
                    "messages": messages,
                    "tools": tools,
                    "reasoning_effort": effort,
                    "thinking": {"type": "enabled"},
                    "max_tokens": 2048,
                }
            ),
            {"Content-Type": "application/json", "Authorization": "Bearer " + key},
        )
        reply = conn.getresponse()
        if reply.status != 200:
            raise RuntimeError(f"DeepSeek returned HTTP {reply.status}")
        return json.load(reply)
    finally:
        conn.close()


def trial(client, model, effort, category, key, fixtures):
    messages = [
        {
            "role": "system",
            "content": "Use the provided aidbg debugger tool to inspect this test fixture. Give a concise answer.",
        },
        {"role": "user", "content": PROMPTS[category]},
    ]
    requests, evidence = [], []
    answer, returned_model = "", model
    available = TOOLS + ([TRACE_TOOL] if category == "lifecycle" else [])
    for _ in range(8):
        start = time.monotonic()
        result = completion(key, model, effort, messages, available)
        latency = (time.monotonic() - start) * 1000
        returned_model = result["model"]
        msg = result["choices"][0]["message"]
        # Replay the provider message in memory only, as required for tool calls.
        messages.append(msg)
        calls = msg.get("tool_calls", [])
        usage = result.get("usage", {}).get("completion_tokens_details") or {}
        record = {
            "attribution": "tool"
            if category == "tool"
            else "mixed"
            if calls
            else "diagnosis",
            "reasoning_tokens": usage.get("reasoning_tokens"),
            "finish_reason": result["choices"][0].get("finish_reason"),
            "before_tool_ms": round(latency, 2) if calls else None,
            "calls": [],
        }
        requests.append(record)
        if not calls:
            answer = msg.get("content") or ""
            break
        for call in calls:
            start = time.monotonic()
            command = ""
            log = {"tool": call["function"]["name"], "outcome": "ok"}
            try:
                arguments = json.loads(call["function"]["arguments"])
                if log["tool"] == "trace_api" and category == "lifecycle":
                    command = arguments
                    content = trace_api(client, fixtures, arguments)
                else:
                    command = arguments["command"]
                    if (
                        log["tool"] != "gdb"
                        or not isinstance(command, str)
                        or not COMMAND.fullmatch(command)
                    ):
                        raise ValueError(DESCRIPTION)
                    reply = client.rpc(
                        "tools/call", name="gdb", arguments={"command": command}
                    )
                    content = "\n".join(
                        v.get("text", "") for v in reply.get("content", [])
                    )
                    data = reply.get("structuredContent") or {}
                    rows = [x["value"] for x in data.get("output", [])]
                    errors = [r for r in rows if r.get("kind") == "script_error"]
                    if not content.strip() and not errors:
                        raise RuntimeError("agent bridge received no debugger output")
                    if (
                        reply.get("isError")
                        or errors
                        or data.get("error")
                        or data.get("target_error")
                    ):
                        raise ValueError(
                            str(
                                errors
                                or data.get("error")
                                or data.get("target_error")
                                or content
                            )[:1500]
                        )
            except (KeyError, TypeError, ValueError) as exc:
                content = str(exc)
                log.update(outcome="model_error", root_cause=content, feedback=content)
            log["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
            classify_call(log, command, content)
            record["calls"].append(log)
            evidence.append({"command": command, "response": content[:8000]})
            messages.append(
                {"role": "tool", "tool_call_id": call["id"], "content": content[:8000]}
            )
    return returned_model, requests, evidence, answer


def classify_call(call, command, content):
    """Grade against the read-only command surface and the actual debugger reply."""
    if content == DESCRIPTION:
        cause = (
            "non-bare expression"
            if isinstance(command, str) and command.startswith(("p ", "ptype "))
            else "unsupported command"
        )
    elif content.startswith("Script failed:"):
        detail = content.splitlines()[1]
        if detail.startswith("No local or parameter named "):
            name = detail.split()[5]
            if not name.startswith(("uv_", "epoll_")):
                call.update(outcome="probe")
                call.pop("root_cause", None)
                call.pop("feedback", None)
                return
            cause = "global symbol or type passed as a frame variable"
        elif detail.startswith("target process no longer exists"):
            cause = "inspected a finished target"
        else:
            cause = detail
    else:
        return
    call.update(
        outcome="model_error", root_cause=cause, feedback=content.split("\n    at ")[0]
    )


def grade(category, pid, evidence, answer):
    if category == "tool":
        obj = re.search(r"\{[^{}]*\}", answer)
        try:
            fields = json.loads(obj.group()) if obj else {}
        except ValueError:
            fields = {}
        success = (
            fields.get("tid") == pid
            and fields.get("frame") == 1
            and any(x["command"] == "frame 1" for x in evidence)
        )
    elif category == "lifecycle":
        # ASLR changes absolute addresses between runs. Match a candidate
        # by its offset from the driver's static loop. This excludes the
        # internal async handle which libuv initializes in both variants.
        matches = {"A": set(), "B": set()}
        timer_closed = set()
        for row in evidence:
            command = row["command"]
            if not isinstance(command, dict):
                continue
            try:
                data = json.loads(row["response"])
            except ValueError:
                continue
            calls = data.get("calls", [])
            timers = {c["args"][1] for c in calls if c["name"] == "uv_timer_init"}
            closed = {c["args"][0] for c in calls if c["name"] == "uv_close"}
            mode = command["mode"]
            if (
                data.get("end") != ("exit" if mode == "A" else "timeout")
                or "uv_close" not in command["functions"]
            ):
                continue
            timers.update(
                c["args"][0]
                for c in calls
                if c["name"] in ("uv_timer_start", "uv_timer_stop")
            )
            if timers & closed:
                timer_closed.add(mode)
            for call in calls:
                if call["name"] != "uv_async_init":
                    continue
                loop, handle = call["args"][:2]
                if (handle in closed) == (
                    mode == "A"
                ) and handle.lower() in answer.lower():
                    matches[mode].add(int(handle, 16) - int(loop, 16))
        success = (
            timer_closed == {"A", "B"}
            and bool(matches["A"] & matches["B"])
            and "async" in answer.lower()
        )
    else:
        success = bool(
            evidence and "epoll" in answer.lower() and "uv_run" in answer.lower()
        )
    return success


def run(args, directory, key, category, profile, effort, repetition):
    socket = str(directory / "debug.sock")
    server = subprocess.Popen(
        [args.bin / "aidbg-server", "--socket", socket, "--state-dir", directory],
        env={**os.environ, "DEBUGINFOD_URLS": ""},
    )
    client = None
    cleanup = ExitStack()
    try:
        for _ in range(200):
            if Path(socket).exists():
                break
            time.sleep(0.025)
        client = Client(str(args.bin / "aidbg"), socket, os.urandom(20).hex())
        exe = (args.fixtures / profile / "service").resolve()
        fixtures = FixtureRuns(client, exe, cleanup)
        pid = fixtures.launch("B", False)
        # Wait until libuv actually reached its kernel wait, independent of model response time.
        for _ in range(200):
            if "ep" in Path(f"/proc/{pid}/wchan").read_text():
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("fixture did not reach epoll wait")
        client.tool("gdb", command="interrupt")
        probe = client.rpc(
            "tools/call", name="gdb", arguments={"command": "info threads"}
        )
        if not any(
            str(pid) in item.get("text", "") for item in probe.get("content", [])
        ):
            raise RuntimeError("debugger preflight did not return the selected thread")
        model, requests, evidence, answer = trial(
            client, args.model, effort, category, key, fixtures
        )
        success = grade(category, pid, evidence, answer)
        return {
            "model": model,
            "effort": effort,
            "category": "diagnosis" if category == "lifecycle" else category,
            "case": f"libuv-{profile}-{category}",
            "run": str(repetition),
            "client": args.versions["aidbg"],
            "server": args.versions["aidbg-server"],
            "environment": platform.release() + "-" + platform.machine(),
            "budget": "8 requests, 2048 output tokens/request",
            "success": success,
            "requests": requests,
            "evidence": evidence,
            "answer": answer,
            "target_pid": pid,
        }
    finally:
        try:
            if client:
                client.close()
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            finally:
                cleanup.close()


def trials(args, key):
    args.bin = args.bin.resolve()
    args.versions = {}
    for name in ("aidbg", "aidbg-server"):
        with (args.bin / name).open("rb") as binary:
            args.versions[name] = hashlib.file_digest(binary, "sha256").hexdigest()
    cases = (
        (("tool", "dwarf"), ("diagnosis", "dwarf"), ("diagnosis", "dynamic"))
        if args.suite == "late"
        else (("lifecycle", "dwarf"), ("lifecycle", "dynamic"))
    )
    for rep in (1, 2):
        for category, profile in cases:
            for effort in ("low", "high"):
                with tempfile.TemporaryDirectory() as tmp:
                    yield run(args, Path(tmp), key, category, profile, effort, rep)


def remote_trials(args, key):
    cmd = shlex.join(
        [
            "python3",
            "-B",
            str(args.remote_runner),
            "--worker",
            "--bin",
            str(args.bin),
            "--fixtures",
            str(args.fixtures),
            "--suite",
            args.suite,
            "--model",
            args.model,
        ]
    )
    proc = subprocess.Popen(
        ["ssh", "-T", "-o", "BatchMode=yes", "--", args.ssh_host, cmd],
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    try:
        remaining = 8 * (12 if args.suite == "late" else 8)
        for line in proc.stdout:
            event = json.loads(line)
            if "row" in event:
                yield event["row"]
                continue
            request = event["request"]
            tools = request["tools"]
            if (
                remaining == 0
                or tools not in (TOOLS, TOOLS + [TRACE_TOOL])
                or request["effort"] not in ("low", "high")
            ):
                raise RuntimeError("Unexpected request from the evaluation worker")
            remaining -= 1
            reply = completion(
                key, args.model, request["effort"], request["messages"], tools
            )
            proc.stdin.write(json.dumps(reply) + "\n")
            proc.stdin.flush()
    finally:
        proc.stdin.close()
        if proc.wait(timeout=20):
            raise RuntimeError("Remote evaluation worker exited with an error")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    role = p.add_mutually_exclusive_group(required=True)
    role.add_argument("--key-file", type=Path)
    role.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--bin", type=Path, required=True)
    p.add_argument("--fixtures", type=Path, required=True)
    p.add_argument("--output", type=Path)
    p.add_argument(
        "--ssh-host",
        help="Run fixtures on this SSH host; keep API authentication local",
    )
    p.add_argument(
        "--remote-runner",
        type=Path,
        help="Remote path to this script (beside session.py)",
    )
    p.add_argument("--suite", choices=("late", "startup"), default="late")
    p.add_argument("--model", default="deepseek-flash")
    args = p.parse_args()
    if args.worker:
        for row in trials(args, None):
            print(json.dumps({"row": row}), flush=True)
        return
    if not args.output or bool(args.ssh_host) != bool(args.remote_runner):
        p.error("provide --output; --ssh-host and --remote-runner must appear together")
    key = args.key_file.read_text().strip()
    with args.output.open("x", encoding="utf-8") as out:
        rows = remote_trials(args, key) if args.ssh_host else trials(args, key)
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            print(
                row["case"],
                row["effort"],
                row["run"],
                row["success"],
                len(row["requests"]),
                flush=True,
            )


if __name__ == "__main__":
    main()
