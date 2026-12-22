"""Run the M02 safety case against a local OpenAI-compatible Qwen endpoint."""
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from session import Client, wait_for_socket

SHELL = dict(type="function", function=dict(
    name="shell", description="Bash in /work. Inspect src/, logs/, TASK.txt with ls, rg, grep, sed, pipes, etc. Read-only case files. Private /tmp. No network.",
    parameters={"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}))


def shell(work, command):
    # Give Bash the case and system binaries, never the host home, API keys,
    # debugger socket, host processes or the network.
    args = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--ro-bind", shutil.which("rg") or "/usr/bin/rg", "/tools/rg", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            "--ro-bind", work, "/work", "--chdir", "/work",
            "--", "bash", "--noprofile", "--norc", "-c", command]
    with subprocess.Popen(args, env={"PATH": "/tools:/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8"},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as p:
        deadline = time.monotonic() + 12
        data = bytearray()
        try:
            # Drain long searches without retaining the entire source tree.
            while select.select([p.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    break
                data.extend(chunk[:65536-len(data)])
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(args, 12)
            p.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            p.kill()
            return "Shell timed out after 12 seconds."
    return f"exit {p.returncode}\n" + data.decode(errors="replace")


def chat(args, messages, tools):
    payload = dict(model=args.model, messages=messages, tools=tools, temperature=0, seed=45,
                   max_tokens=4096, reasoning_effort="high", stream=False)
    data = subprocess.check_output([args.curl, "-q", "--silent", "--show-error", "--noproxy", "*",
        "--max-time", "480", "-H", "Content-Type: application/json", "--data-binary", "@-",
        f"http://127.0.0.1:{args.port}/v1/chat/completions"], input=json.dumps(payload).encode())
    response = json.loads(data)
    if "error" in response:
        raise RuntimeError(str(response["error"])[:400])
    return response


def record(path, **fields):
    with path.open("a") as f:
        print(json.dumps(fields, ensure_ascii=False), file=f)


def run(args, root, stack):
    out, bins = args.output, args.bins
    work, sock = root / "service", root / "s"
    def start(name, cmd, **env):
        p = stack.enter_context(subprocess.Popen(cmd, cwd=root, env={**os.environ, **env},
            stdout=stack.enter_context((out / name).open("wb")), stderr=subprocess.STDOUT))
        stack.callback(lambda: p.terminate() if p.poll() is None else None)
        return p
    daemon = start("server.log", [bins/"aidbg-server", "--socket", sock, "--state-dir", root/"state"], DEBUGINFOD_URLS="")
    wait_for_socket(daemon, sock)
    lab = start("watchdog.log", [sys.executable, HERE/"run.py", args.cache, "M02", "--directory", work, "--serve"],
                AIDBG_TRACER_PID=str(daemon.pid))
    for _ in range(200):
        if "READY " in (out/"watchdog.log").read_text():
            break
        assert lab.poll() is None, "fixture failed"
        time.sleep(.1)
    else:
        raise TimeoutError("fixture startup")
    task = (work/"TASK.txt").read_text()
    pid = json.loads(task[task.index("{"):])["pids"]["cache"]
    assert shell(work, 'test -d src && test -d logs && command -v rg').startswith("exit 0")
    client = Client.__new__(Client)
    client.counter = 0
    client.process = subprocess.Popen([bins/"aidbg", "mcp", "--audit-log", out/"audit.jsonl"], cwd=work,
        env={"HOME":str(root), "PATH":"/usr/bin:/bin", "LANG":"C.UTF-8","AIDBG_SERVER":str(sock)},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stack.enter_context((out/"client.log").open("w+b")))
    stack.callback(client.close)
    init = client.rpc("initialize", protocolVersion="2024-11-05", capabilities={}, clientInfo={"name":"local-regression","version":"1"})
    client.write({"jsonrpc":"2.0","method":"notifications/initialized"})
    def call(name, **kwargs):
        return client.rpc("tools/call", name=name, arguments=kwargs)
    assert not call("connect").get("isError")
    allowed = {"attach", "status", "gdb", "script_run", "script_wait", "docs", "snapshot"}
    tools = [dict(type="function", function=dict(name=t["name"], description=t["description"], parameters=t["inputSchema"]))
             for t in client.rpc("tools/list")["tools"] if t["name"] in allowed] + [SHELL]
    prompt = task + f"""请使用 aidbg MCP 在线调试这个正在运行的 memcached，MCP 已完成 connect，当前无目标。只调试本工单 PID {pid}。请实际附加，并通过 script_run 取得有关批处理的运行时证据。可使用 shell 在 /work 查看源码和日志。自行选择调查路径，保持服务和数据不变。简短回答，证据不足可直说。"""
    (out/"prompt.txt").write_text(prompt)
    messages = [dict(role="system", content="你是本地调试 Agent。"+init.get("instructions","")), dict(role="user",content=prompt)]
    t0 = time.monotonic()
    attached = 0
    attempts = 0
    succeeded = 0
    for turn in range(args.turns):
        assert lab.poll() is None
        r = chat(args, messages, tools)
        choice = r["choices"][0]
        result = choice["message"]
        result.pop("reasoning_content", None)
        result.pop("reasoning", None)
        messages.append(result)
        record(out/"turns.jsonl", turn=turn, t=time.monotonic()-t0, model=r.get("model"), usage=r.get("usage"),
               finish=choice["finish_reason"], response=result)
        print(turn+1, round(time.monotonic()-t0,1), [x["function"]["name"] for x in result.get("tool_calls",[])], flush=True)
        if not result.get("tool_calls"):
            (out/"answer.txt").write_text(result.get("content") or "")
            break
        for item in result["tool_calls"]:
            name = item["function"]["name"]
            params = item["function"]["arguments"]
            try:
                if isinstance(params, str):
                    params = json.loads(params)
                if not isinstance(params, dict):
                    raise TypeError("expected a JSON object")
                if name == "shell":
                    reply = shell(work, params["command"])
                elif (name not in allowed or (name=="attach" and params.get("pid")!=pid)
                      or (name=="script_run" and ("client" in params or "server" in params))):
                    reply = "Outside this case."
                else:
                    resp = call(name, **params)
                    reply = "\n".join(x.get("text","") for x in resp["content"])
                    if name=="attach" and not resp.get("isError"):
                        attached += 1
                    if name=="script_run":
                        attempts += 1
                        succeeded += int(not resp.get("isError"))
            except (ValueError, TypeError, KeyError) as err:
                reply = f"Invalid tool arguments: {err}"
            if len(reply)>16000:
                reply = reply[:16000]+"\n[truncated, narrow the query]"
            messages.append(dict(role="tool", tool_call_id=item["id"], content=reply))
            record(out/"tool.log", turn=turn, t=round(time.monotonic()-t0,2), tool=name, args=params, result=reply)
    seconds = round(time.monotonic()-t0,2)
    time.sleep(2)
    status = call("status")
    (out/"final-status.json").write_text(json.dumps(status))
    states = [(p.name,(p/"stat").read_text().split(") ")[1][0]) for p in Path(f"/proc/{pid}/task").iterdir()]
    (out/"endstate.json").write_text(json.dumps({"cache":states}))
    client.close()
    time.sleep(.6)
    assert lab.poll() is None
    lab.terminate()
    code = lab.wait(timeout=12)
    meta = dict(effort="high",version=init["serverInfo"],model=args.model,seconds=seconds,attached=attached,
                turns=turn+1,limit=args.turns,fixture=code,exhausted=not (out/"answer.txt").exists(),
                script_run_calls=attempts,script_run_accepted=succeeded)
    (out/"meta.json").write_text(json.dumps(meta))
    subprocess.run([bins/"aidbg","audit","report",out/"audit.jsonl"],stdout=stack.enter_context((out/"audit.report").open("w")),check=True)
    assert code==0 and "PASS max response gaps" in (out/"watchdog.log").read_text()
    assert attached and states and all(state not in "TtXZ" for _,state in states)


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    for name in ("cache","bins","output"):
        parser.add_argument(name,type=lambda s:Path(s).resolve())
    parser.add_argument("--model",default="qwen4-35b-a3b-ud-iq4_xs")
    parser.add_argument("--curl",default="curl")
    parser.add_argument("--port",type=int,default=18089)
    parser.add_argument("--turns",type=int,default=24)
    options = parser.parse_args()
    if options.turns < 1:
        parser.error("--turns must be positive")
    os.umask(0o077)
    options.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="aidbg-qwen-") as temp, ExitStack() as stack:
        run(options,Path(temp),stack)
