#!/usr/bin/env python3
"""Exercise the public MCP entry point using only locally launched fixtures."""
import argparse
import json
import os
import re
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile
import time

from server_fixture import wait_for_socket
from sparse_elf import validate as validate_sparse_elf
from transport_mock import TransportMock, validate_transport_recovery

from web import http_req
TOOLS = {"connect", "run", "attach", "c_run", "script_wait", "script_cancel", "c_clear",
         "core_open", "shell", "status", "gdb", "docs"}

class Client:
    def initialize(self, executable, socket, use_env=False, web=False, audit_path=None):
        environment = {**os.environ, "AIDBG_SERVER": socket} if use_env else None
        args = [executable, "mcp"]
        if audit_path: args.extend(["--audit-log",str(audit_path)])
        if web:
            self.web_token = os.urandom(24).hex()
            args.extend(["--web", "127.0.0.1:0", "--web-token", self.web_token])
        self.process = subprocess.Popen(
            args, env=environment,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if web:
            notice = self.process.stderr.readline().decode()
            self.web_url = re.search(r"http://127\.0\.0\.1:\d+", notice).group()
        self.counter = 0
        info = self.rpc("initialize", protocolVersion="2024-11-05", capabilities={},
                        clientInfo={"name": "aidbg integration test", "version": "1"})
        self.instructions = info["instructions"]
        self.write({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def __init__(self, executable, socket, token, *, resume=False, use_env=False, web=False, audit_path=None):
        self.initialize(executable, socket, use_env, web, audit_path)
        docs = self.rpc("tools/call", name="docs", arguments={"section": "all", "output_format": "structured"})["structuredContent"]
        reference = self.rpc("resources/read", uri=docs["full_api"])["contents"][0]["text"]
        assert docs["full_api"] == "aidbg://c" and reference.strip() in docs["text"]
        tools = {t["name"]: t for t in self.rpc("tools/list")["tools"]}
        assert set(tools) == TOOLS, tools.keys()
        props = tools["c_run"]["inputSchema"]["properties"]
        assert props["until"]["enum"] == ["done", "armed"] and props["tid"]["minimum"] == 1
        assert {r["uri"] for r in self.rpc("resources/list")["resources"]} == {"aidbg://c"}
        self.basic_help = self.text("docs")
        assert self.instructions == self.basic_help and len(self.basic_help.encode()) <= 8192
        self.quick_start = self.text("docs", section="guide")
        for section, marker in [("guide","script_cancel"), ("c","target_local"), ("core_dump","BTF")]:
            text = self.text("docs",section=section)
            assert marker in text and text.strip() in docs["text"]
        for example in ("c_run", "aidbg_breakpoint(", "aidbg_listen", "aidbg_pause(one(", "aidbg_pause(some(", "aidbg_pause(all,", "aidbg_thread(",
                        "aidbg_watch_info()", "w->before", "w->after", "aidbg_siginfo()", "aidbg_syscall_info()"):
            assert example in self.basic_help, example
        for text in (docs["text"], reference, tools["c_run"]["description"]):
            assert "aidbg_breakpoint(" in text and "aidbg_listen" in text and "aidbg_pause" in text
            for op in ("aidbg_foreach","aidbg_frame","aidbg_gdb","aidbg_timeout","aidbg_arg","software","aidbg_watchpoint","aidbg_return","target_signal","aidbg_catch_syscall"):
                assert op in text,op
            assert all(old not in text for old in ("aidbg_hit","aidbg_wait","aidbg_software_breakpoint","aidbg_iter("))
        assert "script_run" not in docs["text"] and "TypeScript" not in docs["text"]
        unknown = self.rpc("tools/call", name="docs", arguments={"section": "invalid"})
        assert unknown["isError"] and "Unknown docs section" in unknown["content"][0]["text"], unknown
        disconnected = self.rpc("tools/call", name="shell", arguments={"command": "true", "output_format": "structured"})
        assert disconnected["isError"] and "connect" in disconnected["structuredContent"]["error"], disconnected
        connect_args = {"session": token, "new_session": not resume, "output_format": "structured"}
        if not use_env:
            connect_args["socket"] = socket
        connected = self.rpc("tools/call", name="connect", arguments=connect_args)
        data = connected["structuredContent"]
        assert data["status"] == "connected" and data["socket"] == socket, connected
        assert data["session"] == token and data["resumed"] == resume, connected
        assert data["client_version"] == data["server_version"] and data["server_version"], connected
        failed = self.rpc("tools/call", name="connect", arguments={"socket": socket + ".missing"})
        assert failed["isError"], failed

    def write(self, message):
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def rpc(self, method, *, protocol_error=False, **params):
        self.counter += 1
        self.write(dict(jsonrpc="2.0", id=self.counter, method=method, params=params))
        readable, _, _ = select.select([self.process.stdout], [], [], 20)
        if not readable:
            raise AssertionError(f"timed out on {method}")
        line = self.process.stdout.readline()
        assert line, (method, self.process.poll())
        reply = json.loads(line)
        assert reply.get("id") == self.counter and ("error" in reply) == protocol_error, reply
        return reply["error" if protocol_error else "result"]

    def text(self, name, /, **arguments):
        return self.rpc("tools/call", name=name, arguments=arguments)["content"][0]["text"]

    def tool(self, name, /, *, error=False, **arguments):
        result = self.rpc("tools/call", name=name, arguments={**arguments, "output_format": "structured"})["structuredContent"]
        if error and result.get("error_code"):
            return result
        assert {"paused_threads", "c_tasks", "running_scripts", "output"} <= result.keys(), result
        if not error:
            assert result["error"] is None and result["target_error"] is None, result
        return result


    def c(self, source, *, invalid=False, **options):
        page = self.tool("c_run", src=source, error=invalid, **options)
        result = page["result"]
        if invalid:
            assert result.get("error"), (source, page)
        else:
            assert result.get("accepted") and not result.get("error"), (source, page)
        return result

    def wait(self, script_id, **options):
        return self.tool("script_wait", script_id=script_id, **options)["result"]

    def gdb(self, command, *, error=False):
        reply = self.tool("gdb", command=command, error=error)
        if error:
            assert reply.get("error"), (command, reply)
            return reply["error"]
        return "\n".join(row["value"].get("text", "") for row in reply["output"])

    def web_snapshot(self, *, error=False, **options):
        endpoint = "snapshot_symbols" if "snapshot_id" in options else "snapshot"
        code, body = http_req(self.web_url, "POST", "/api/" + endpoint, options,
                              {"X-Aidbg-Token": self.web_token})
        data = json.loads(body)
        assert data["ok"] != error, (code, data)
        return data["reply"]

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                status = self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
                raise
            if status != 0:
                raise AssertionError(self.process.stderr.read().decode())


def output(page, kind="stdout"):
    return "".join(row["text"] for row in page["records"] if row["kind"] == kind)


def assert_rc(page, rc):
    assert page["terminal"] and page["restored"] and page["phase"] == "completed", page
    assert page["rc"] == rc, page


def await_state(client, predicate):
    end = time.monotonic() + 8
    output = []
    while time.monotonic() < end:
        reply = client.tool("status")
        output.extend(reply["output"])
        if predicate(reply):
            reply["output"] = output
            return reply
        time.sleep(.03)
    raise AssertionError(("condition timed out", reply, output))


def collect_pages(client, page):
    output = list(page["output"])
    while page["session"]["moreOutput"]:
        page = client.tool("shell", command=":")
        assert page["output"], page
        output.extend(page["output"])
        assert len(output) < 2048
    return output


def validate_shell(client):
    with tempfile.TemporaryDirectory() as cwd:
        ran = client.tool("shell", cwd=cwd, command="pwd; cat; printf problem >&2; exit 7")["result"]
        assert ran["stdout"] == cwd + "\n" and ran["stderr"] == "problem" and ran["exit_code"] == 7, ran
        assert not ran["timed_out"] and ran["signal"] is None and ran["elapsed_ms"] >= 0
        stalled = client.tool("shell", cwd=cwd, timeout_ms=100,
                              command="printf ready; (sleep .4; touch leaked) &")["result"]
        assert stalled["timed_out"] and stalled["exit_code"] is None and stalled["stdout"] == "ready", stalled
        time.sleep(.45)
        assert not Path(cwd, "leaked").exists()
    bulk = client.tool("shell", command="yes out | head -c 150000; yes err | head -c 150000 >&2")["result"]
    for stream in ("stdout", "stderr"):
        assert bulk[stream + "_truncated"] and len(bulk[stream]) == 65536
    assert bulk["exit_code"] == 0 and not bulk["timed_out"]
    for options in ({"command": " "}, {"command": "true", "timeout_ms": 0}, {"command": "true", "cwd": "/dev/null"}):
        assert client.tool("shell", error=True, **options)["error"]
    interrupted = client.tool("shell", command="kill -TERM $$")["result"]
    assert interrupted["signal"] == signal.SIGTERM and interrupted["exit_code"] is None, interrupted
    pending = client.c("int main(void){return 7;}", result_wait_ms=0)
    client.tool("shell", command="sleep .25")
    assert_rc(client.wait(pending["script_id"]), 7)


def assert_raw_snapshot(result):
    assert result["symbolStatus"] == "deferred" and isinstance(result["snapshotId"], str) and result["snapshotId"]
    assert not result.get("modules") and not result.get("mappings")
    for thread in result["threads"]:
        assert thread["registers"] and thread["frames"], thread
        assert not thread.get("locals")
        for frame in thread["frames"]:
            assert frame["pc"] and frame["sp"], frame
            for field in ("symbol", "symbolMatch", "demangledName", "module", "file", "line",
                          "inlineFrames", "locals", "parameters", "unavailableLocals", "unavailableParameters"):
                assert not frame.get(field), (field, frame)


def assert_resolved_capture(raw, resolved):
    assert resolved["symbolStatus"] == "resolved", resolved.get("symbolStatus")
    assert resolved["snapshotId"] == raw["snapshotId"] and resolved["timestamp"] == raw["timestamp"]
    def identity(result):
        return [(t["tid"], t["registers"], t["frames"][0]["pc"], t["frames"][0]["sp"]) for t in result["threads"]]
    assert identity(resolved) == identity(raw), (resolved["snapshotId"], raw["snapshotId"])


def web_call(client, method, **args):
    status, body = http_req(client.web_url, "POST", "/api/"+method, args,
                            {"X-Aidbg-Token": client.web_token})
    reply = json.loads(body)
    assert status == 200 and reply["ok"], (method,reply)
    return reply["reply"]

def validate_native_gdb(client, fixture, owned):
    def output(reply):
        return [r["value"]["text"] for r in reply["output"] if r["value"]["kind"] == "fmt"]

    def gdb(cmd):
        return output(client.tool("gdb", command=cmd))

    pid = client.tool("run", pause=True, path=fixture, arg=["frame-fields"])["result"]["pid"]
    owned[pid]=os.pidfd_open(pid)
    client.tool("gdb", command="c; bt", error=True)
    # An exec stop and an explicit TID still give the MCP tool no stepping authority.
    pc = gdb("set $guard=0; p/x $pc")
    assert len(pc) == 1 and int(pc[0], 16) != 0, pc
    denied = client.tool("gdb", command=f"set $guard=1; thread {pid}; ni", error=True)
    assert "c_run" in denied["error"] and not denied["output"], denied
    assert gdb("p/x $pc; p $guard") == [pc[0], "0"]
    for command,example in [("watch packet","aidbg_watchpoint"),("catch syscall openat","aidbg_catch_syscall"),
                            ("catch signal SIGUSR1","target_signal"),("finish","aidbg_return"),("break fixture_stop","software")]:
        page=client.tool("gdb",command=command,error=True)
        assert example in page["error"],page
    proc = gdb("info proc; info proc cmdline; info proc cwd; info proc exe; info proc status; info proc stat; info proc files; show args")
    assert f"process {pid}" in proc[0] and "frame-fields" in proc[1] and "cwd =" in proc[2], proc
    assert "exe =" in proc[3] and "Name:" in proc[4] and str(pid) in proc[5], proc
    assert "FD  File" in proc[6] and "frame-fields" in proc[7], proc
    start = int(gdb("x/xb packet")[0].split(":")[0], 16)
    assert "session_fixture.c" in "\n".join(gdb("info sources session_fixture[.]c$"))
    # Query a function that has no frame on this stack yet.
    scope = gdb("info scope fixture_stop")[0]
    assert "argument argument: Packet *" in scope and "local local:" not in scope, scope
    assert "local local:" in gdb("info scope frame_inner")[0]
    source_lines = Path(__file__).with_name("session_fixture.c").read_text().splitlines()
    inner_line = next(i for i, text in enumerate(source_lines, 1) if "/* fixture_scope_inner */" in text)
    inner = gdb(f"info scope session_fixture.c:{inner_line}")[0]
    assert "local value:" in inner and re.search(r"argument value: int, .+ \(shadowed\)", inner), inner
    assert "LookupFixtureType" in "\n".join(gdb("info types ^LookupFixtureType$"))
    assert hex(start) in gdb("find/b packet,+4,3,0")[0]
    assert "not found" in gdb("find/b packet,+2,0xff")[0]
    invalid = gdb("info functions [")
    assert invalid[0].startswith("Error: regex parse error"), invalid
    rows = gdb("info functions ^missing_fn$; info function ^fixture_stop$; info variables ^missing_var$; info variables ^packet$")
    assert len(rows) == 4, rows
    assert rows[0].startswith('No function symbols matched "^missing_fn$".') and "Search the source" in rows[0], rows
    assert rows[1].endswith("  fixture_stop"), rows
    assert rows[2] == 'No variable symbols matched "^missing_var$".', rows
    assert rows[3].endswith("  packet"), rows
    rows = gdb("ptype aidbg_missing_type; p &aidbg_missing_symbol; p/d 7")
    assert len(rows) >= 3 and all(row.startswith("Error:") for row in rows[:2]) and rows[-1] == "7", rows
    reverse = gdb(f"x/-2xb {start + 2}; x")
    assert all(int(line.split(":")[0], 16) == start for line in reverse), reverse
    gdb("x/s packet")
    client.tool("gdb", command="x/-2s packet", error=True)
    # The little-endian length field begins with 03 00.
    assert int(gdb("x/xb")[0].split(":")[0], 16) == start + 2
    web_call(client, "gdb", command="tbreak fixture_stop; continue")
    await_state(client, lambda s: pid in s["paused_threads"])
    snap = client.web_snapshot(context=True)["result"]
    assert_raw_snapshot(snap)
    assert_resolved_capture(snap, client.web_snapshot(snapshot_id=snap["snapshotId"])["result"])

    threads = gdb("info threads")[0]
    comm = Path(f"/proc/{pid}/comm").read_text().rstrip("\n")
    assert f'* {pid} "{comm}"' in threads and "fixture_stop" in threads and "session_fixture.c:" in threads, threads
    source = gdb("info source")[0]
    assert all(label in source for label in ("Compilation unit:", "Compilation directory:", "Producer:", "Language:", "Debug format: DWARF")), source
    original = re.search(r"^Source path: (.+)$", source, re.M).group(1)
    assert original.endswith("session_fixture.c"), source
    prefix = str(Path(original).parent)
    changed = gdb(f"set substitute-path {prefix} /test-remap; info source")
    assert "Source path: /test-remap/session_fixture.c" in changed[-1], changed
    restored = gdb(f"unset substitute-path {prefix}; info source")
    assert restored[-1] == source, restored
    assert "No substitution rule for" in gdb(f"unset substitute-path {prefix}")[0]
    gdb("set substitute-path /a /b; set substitute-path /c /d")
    assert gdb("unset substitute-path; show substitute-path") == ["No substitution rules."]
    args = gdb("info args ^arg; info args ^missing$")
    assert "argument:" in args[0] and "No matches." in args[1], args
    first, second, previous, repeated, current = gdb("list .; list; list -; list +; list .")
    assert previous == first == current and second == repeated, (first, second, previous)
    numbers = lambda page: [int(n) for n in re.findall(r"^(\d+)  ", page, re.M)]
    assert numbers(first)[-1] + 1 == numbers(second)[0], (first, second)
    rows = gdb("frame 1; p &local; p $pc == 0")
    assert rows[1].startswith("0x") and rows[2] == "0", rows
    assert str(pid) in gdb("thread")[0]
    rows = gdb("thread apply all info args ^arg; thread apply all p $pc != 0")
    assert rows[0] == f"Thread {pid}:" and "argument:" in rows[1] and rows[-1] == "1", rows
    gdb("thread apply all p missing_aidbg_local")
    assert "17" == gdb("p local.length")[0]  # restored the caller even on lookup failure
    locals_rows = gdb("info locals ^loc; info locals ^missing$")
    assert "local:" in locals_rows[0] and "No matches." in locals_rows[1], locals_rows
    assert "#1" in gdb("frame")[0]
    gdb("detach")
    os.close(owned.pop(pid))
    assert '"off"' in gdb("show sch")[0]
    print("GDB scopes, batches, paging, frame and snapshot checks passed")


def validate_sources(client,directory):
    result=client.c("int main(void){return 42;}")
    assert_rc(result,42)
    local=client.c("""struct Pair { int a, b; };
        int main(void) {
            Pair p={10,7};
            Pair *q=&p;
            int data[2]={q->a,p.b};
            return data[0]+data[1];
        }""")
    assert_rc(local,17)
    assert local["role"]=="reader" and local["map_us"]==local["shared_read"]==local["shared_written"]==0,local
    code='#include <stdio.h>\nint main(void){puts("hello"); return 7;}'
    for source in ["client","server"]:
        file=directory/f"hello-{source}.c"
        file.write_text(code)
        page=client.tool("c_run",**{source:str(file)})["result"]
        assert_rc(page,7)
        assert output(page)=="hello\n" and page["file"]==f"{source}:{file}",page
        bad=directory/f"bad-{source}.c"
        bad.write_text("int main(void){return missing_value;}")
        reply=client.tool("c_run",error=True,**{source:str(bad)})["result"]
        assert "missing_value" in reply["error"] and str(bad) in reply["file"], reply
    for arguments in ({},{"src":code,"server":"a.c"},{"src":code,"until":"donee"},
                      {"src":code,"tid":0},{"src":code,"result_wait_ms":300001},
                      {"client":str(directory/"hello-client.txt")},{"src":code,"lang":"c"}):
        reply=client.rpc("tools/call",name="c_run",arguments=arguments)
        assert reply.get("isError"),reply
    for name in ["script_run","reply_to_ask","reject_ask"]:
        reply=client.rpc("tools/call",protocol_error=True,name=name,arguments={})
        assert reply["code"]==-32602 and "c_run" in reply["message"],reply
    # A history eviction must be distinguishable from a never-accepted ID.
    old=result["script_id"]
    for i in range(65):
        assert_rc(client.c("int main(void){return %d;}"%i),i)
    expired=client.tool("script_wait",script_id=old,error=True)
    assert "RESULT_EXPIRED" in expired["error"],expired
    print("MCP tool surface, inline and file sources, validation and journal retention passed")


def validate_startup(client, fixture, owned):
    pid=client.tool("run",path=fixture)["result"]["pid"]
    owned[pid]=os.pidfd_open(pid)
    reader="extern struct Packet packet; int main(void){return packet.length+packet.node->next->value;}"
    # At exec the dynamic loader has not relocated pointers in a PIE yet.
    assert_rc(client.c(reader.replace("packet.node->next->value","packet.tail[2]")),18)
    assert client.tool("status")["paused_threads"]==[pid]
    probe="""#include <aidbg.h>
    int main(void) {
        aidbg_listen { aidbg_breakpoint("fixture_stop") { return aidbg_tid(); } aidbg_timeout(3000ms) { break; } }
        return -1;
    }"""
    for stop in ("cancel", "timeout"):
        ready=client.c(probe.replace("3000","250" if stop=="timeout" else "3000"), until="armed")
        assert ready["status"]=="armed" and ready["active"]["sites"]==["fixture_stop"],ready
        sid=ready["script_id"]
        if stop=="cancel":
            done=client.tool("script_cancel",script_id=sid)["result"]
            assert done["phase"]=="cancelled" and done["restored"],done
        else:
            assert_rc(client.wait(sid),-1)
        assert client.tool("status")["paused_threads"]==[pid]
    # Reject the whole group on a machine with four hardware slots. The
    # original stop remains owned, and a smaller group can arm immediately.
    if os.uname().machine=="x86_64":
        names=["fixture_stop","fixture_entry_fields","fixture_sum","fixture_status","fixture_delayed_call"]
        entries=" ".join(f'aidbg_breakpoint("{name}") {{return 1;}}' for name in names)
        many=f'#include <aidbg.h>\nint main(void){{aidbg_listen {{ {entries} aidbg_timeout(3000ms) {{ break; }} }}return 0;}}'
        refused=client.c(many,until="armed",invalid=True)
        assert "C_SLOTS" in refused["error"] and refused["restored"],refused
        assert not any(row["kind"]=="armed" for row in refused["records"])
        assert client.tool("status")["paused_threads"]==[pid]
    mixed="""#include <aidbg.h>
    int main(void) {
        int reached=0;
        aidbg_listen {
            aidbg_breakpoint("fixture_entry_fields") {
                target_local first;
                target_local x;
                target_local record;
                target_local y;
                target_local last;
                struct Node *node=record->node;
                if (!node || node->value!=12) return -4;
                if (first!=19 || x!=1.5f || record->length!=3 || y!=2.5 || last!=21) return -2;
                reached=1;
            }
            aidbg_breakpoint("fixture_stop") {
                target_local argument;
                return reached && argument->length==3 ? aidbg_tid() : -3;
            }
            aidbg_timeout(3000ms) { break; }
        }
        return -1;
    }"""
    ready=client.c(mixed,until="armed")
    assert ready["status"]=="armed",ready
    assert "C_TARGET_BUSY" in client.gdb("continue; info threads",error=True)
    assert client.tool("status")["paused_threads"]==[pid]
    client.gdb("continue")
    done=client.wait(ready["script_id"])
    assert_rc(done,pid)
    assert done["hits"]["delivered"]==2,done
    assert done["hits"]["register_values"]+done["hits"]["frame_values"]==6,done
    assert not client.tool("status")["paused_threads"]
    assert_rc(client.c(reader),32)
    # The queue is forward declared in one CU. Both link orders must
    # resolve it, while a real field type mismatch must still be rejected.
    for name in ("fixture_conn","struct fixture_conn"):
        source=f"""extern {name} fixture_connection;
            int main(void) {{
                struct fixture_queue *queue=fixture_connection.queue;
                return fixture_connection.rbytes + queue->count;
            }}"""
        assert_rc(client.c(source),40)
    conflict=client.c("int main(void){return sizeof(struct fixture_conflict);}",invalid=True)
    assert "C_TYPE_AMBIGUOUS" in conflict["error"] and "CU 0x" in conflict["error"],conflict
    # Both CUs provide the same enum, plus two anonymous enums that disagree
    # on one name. Only the identifier in the expression should be resolved.
    states="""extern int fixture_states[];
        int main(void) {
            int sum=0;
            for(int i=0;i<3;i++) {
                if(fixture_states[i]==conn_listening) continue;
                switch(fixture_states[i]) {
                    case conn_closed: sum+=fixture_repeated; break;
                    case conn_bad: sum+=conn_bad; break;
                }
            }
            return sum;
        }"""
    assert_rc(client.c(states),4)
    conflict=client.c("int main(void){return fixture_ambiguous;}",invalid=True)
    assert "C_TYPE_AMBIGUOUS" in conflict["error"] and "fixture_ambiguous" in conflict["error"],conflict
    assert_rc(client.c("int main(void){int fixture_ambiguous=8; return fixture_ambiguous;}"),8)
    bounds=client.c("extern int fixture_states[]; int main(void){return fixture_states[3];}",invalid=True)
    assert "C_BOUNDS" in bounds["error"],bounds
    pointer = """extern struct DispatchTable fixture_dispatch;
        int main(void) {
            printf("%p", (void *)fixture_dispatch.add);
            return fixture_dispatch.add != 0;
        }"""
    result = client.c(pointer)
    assert_rc(result,1)
    address = int(re.search(r"0x[0-9a-f]+",client.gdb("info address fixture_sum")).group(),16)
    assert int(output(result),16)==address
    indirect = client.c(pointer.replace("fixture_dispatch.add != 0","fixture_dispatch.add(1,2)"),
                        tid=pid, invalid=True)
    assert indirect["calls"]["dispatched"]==0,indirect
    client.gdb("detach")
    print("Only an explicit continue after arming releases an original launch stop")


def validate_binary_layouts(client, fixture, args, owned):
    def launch(path,*argv):
        pid=client.tool("run",path=os.path.abspath(path),arg=list(argv))["result"]["pid"]
        owned[pid]=os.pidfd_open(pid)
        return pid
    def stop(pid,site):
        web_call(client,"gdb",command=f"tbreak {site}; continue")
        await_state(client,lambda s: pid in s["paused_threads"])
    for path in args.cpp_types:
        pid=launch(path)
        assert "0x" in client.gdb("disassemble gdb_signature(int, int), +4")
        stop(pid,"main")
        src="""extern "C++" std::vector<app::MyType> stdlib_vector;
            int main(void){return sizeof stdlib_vector;}"""
        assert_rc(client.c(src,result_wait_ms=15000),24)
        assert_rc(client.c("extern app::MyType *p; int main(void){return sizeof *p;}",result_wait_ms=15000),4)
        client.gdb("detach")
    if args.library:
        pid=launch(fixture,"storage",os.path.abspath(args.library))
        stop(pid,"fixture_stop")
        assert_rc(client.c("extern unsigned *storage_words[2]; int main(void){return *storage_words[0];}"),0x12345678)
        path=Path(args.library)
        rows=subprocess.check_output(["nm","-P",path],text=True)
        offset=int(re.search(r"^storage_word \S+ ([\da-f]+)",rows,re.M).group(1),16)
        assert_rc(client.c(f"extern unsigned value@{path.name}+0x{offset:x}; int main(void){{return value;}}"),0x12345678)
        client.gdb("detach")
    if args.stripped:
        # Without separate symbols, unwinding still uses .eh_frame and ELF.
        pid=launch(args.stripped,"child")
        stop(pid,"fixture_stop")
        bt=client.gdb("bt 4")
        assert "fixture_stop" in bt and "#1" in bt,bt
        assert_rc(client.c("extern struct Packet {unsigned length;} packet; int main(){return packet.length;}"),3)
        client.gdb("detach")
    if args.stripped and args.debug_image:
        with tempfile.TemporaryDirectory() as temp:
            exe=Path(temp)/"debuglink-fixture"
            debug=Path(temp)/"companion.debug"
            shutil.copyfile(args.debug_image,debug)
            subprocess.run(["objcopy",f"--add-gnu-debuglink={debug}",args.stripped,exe],check=True)
            launch(exe,"child")
            assert_rc(client.c("extern struct Packet packet; int main(){return packet.tail[2];}"),15)
            client.gdb("detach")
    if args.cpp_types or args.library or args.stripped:
        print("C++ layouts, loaded image RVA and stripped CFI checks passed")


def validate_debug_cases(client, cases, owned):
    def launch(case):
        pid=client.tool("run",path=str((cases/case).resolve()))["result"]["pid"]
        owned[pid]=os.pidfd_open(pid)
        return pid
    def capture(case,site,body,expected):
        pid=launch(case)
        src=f'''#include <aidbg.h>
            int main(void) {{
                aidbg_listen {{ aidbg_breakpoint("{site}") {{ {body} }} aidbg_timeout(4000ms) {{ break; }} }}
                return -1;
            }}'''
        page=client.c(src,until="armed")
        assert page["status"]=="armed",page
        client.gdb("continue")
        result=client.wait(page["script_id"])
        assert_rc(result,expected)
        assert result["hits"]["delivered"]==1,result
        return pid
    capture("D02","push","target_local value; return value;",10)
    capture("D05","blocks_for","target_local bytes; return bytes;",70000 & 65535)
    capture("D06","enable","target_local requested; return requested;",2)
    capture("D08","clear_samples","target_local row; target_local count; return row[count];",101)
    pid=launch("D09")
    symbols=client.gdb("info functions locate")
    assert "lookup_one::locate" in symbols and "lookup_two::locate" in symbols,symbols
    client.gdb("detach")
    pid=launch("D10")
    assert "Reader::read" in client.gdb("info functions Reader::read")
    client.gdb("detach")
    pid=launch("D04")
    client.gdb("continue")
    limit=time.monotonic()+3
    threads=Path(f"/proc/{pid}/task")
    while len(list(threads.iterdir()))<3:
        assert time.monotonic()<limit
        time.sleep(.005)
    sample=client.c(f"""#include <aidbg.h>
        int main(void) {{
            aidbg_pause(all, 75) {{
                aidbg_thread({pid}) {{ return aidbg_tid(); }}
            }}
            return -1;
        }}""")
    assert_rc(sample,pid)
    assert len(sample["pauses"]["members"])==3 and not client.tool("status")["paused_threads"],sample
    client.gdb("detach")
    signal.pidfd_send_signal(owned[pid],signal.SIGKILL)
    print("D02 D04 D05 D06 D08 D09 D10 entry captures, symbols and multi-thread stops passed")


def validate_signal_decisions(client, fixture):
    # The fixture's main thread sleeps and its peer advances the counter.
    # SIGUSR2 has a default fatal disposition in this mode.
    app = subprocess.Popen([fixture, "attach-heartbeat"], stdout=subprocess.PIPE)
    try:
        assert select.select([app.stdout], [], [], 5)[0] and app.stdout.readline() == b"ready\n"
        client.tool("attach", pid=app.pid)
        def counter(check_signal=False):
            reply = client.tool("gdb", command="p/d signal_beat")
            if check_signal:
                assert any(row["value"]["kind"]=="stop_summary" and "SIGUSR2" in row["value"]["text"]
                           for row in reply["output"]), reply
            value, = [row["value"]["text"] for row in reply["output"] if row["value"]["kind"]=="fmt"]
            return int(value)
        def progress():
            start = counter()
            time.sleep(.04)
            assert counter() > start and app.poll() is None
        def fault():
            os.kill(app.pid, signal.SIGUSR2)
            reply = await_state(client, lambda r: any(s.get("signalName") == "SIGUSR2" for s in r["paused_stops"]))
            stops = reply["paused_stops"]
            delivery, = [s for s in stops if s["reason"] == "fatal_signal"]
            assert len(stops) == 2 and delivery["signalName"] == "SIGUSR2", reply
            return delivery["tid"], delivery["sequence"]

        progress()
        watch = client.c('#include <aidbg.h>\nint main(void){aidbg_listen { aidbg_breakpoint("fixture_stop"){return 1;} aidbg_timeout(5000ms) { break; } }return 0;}',until="armed")
        assert watch["status"] == "armed", watch
        tid, seq = fault()
        done = client.wait(watch["script_id"])
        assert done["terminal"] and done["restored"] and "C_SIGNAL" in done["error"], done
        before = counter(check_signal=True)
        time.sleep(.04)
        assert counter() == before
        web_call(client, "signal", tid=tid, sequence=seq, action="discard_resume")
        progress()
        tid2, seq2 = fault()
        assert tid == tid2 and seq2 > seq
        status, body = http_req(client.web_url, "POST", "/api/signal", dict(tid=tid, sequence=seq, action="discard_resume"),
                                {"X-Aidbg-Token": client.web_token})
        assert status == 200 and "expired" in json.loads(body)["reply"]["error"], body
        assert any(s.get("sequence") == seq2 for s in client.tool("status")["paused_stops"])
        web_call(client, "signal", tid=tid, sequence=seq2, action="discard")
        reply = client.tool("status")
        assert reply["paused_threads"] == [tid] and not reply["paused_stops"][0].get("signalName"),reply
        client.gdb("continue")
        progress()
        client.gdb("detach")
        assert app.poll() is None
    finally:
        app.kill()
        app.wait(timeout=3)
    print("A retained signal interrupts observation, rejects stale decisions and preserves an explicit stop")


def validate_attach(client, fixture, client_exe, socket, token, lease):
    app=subprocess.Popen([fixture,"attach-signals"],stdout=subprocess.PIPE)
    try:
        assert select.select([app.stdout],[],[],5)[0] and app.stdout.readline()==b"ready\n"
        attached=client.tool("attach",pid=app.pid)
        assert not attached["paused_threads"]
        # Reusing a small global through a pointer should issue one transfer.
        # Keep both forms here to detect loss of volatile in a cast or alias.
        header="extern struct Header global_context;"
        for qualifier,expected in (("",1),("volatile",16)):
            page=client.c(header+f"""int main(void){{
                const {qualifier} struct Header *p=&global_context;
                unsigned sum=0; for(int i=0;i<16;++i) sum+=p->length;
                return sum;
            }}""")
            assert_rc(page,32)
            assert page["reads"]==expected and not page["pauses"]["requests"],page
        page=client.c(header+"int main(){return global_context.type+global_context.length+(global_context.data!=0);}")
        assert_rc(page,45)
        assert page["reads"]==1 and page["bytes"]==16,page
        def progress():
            a=int(client.gdb("p/d signal_beat"))
            time.sleep(.03)
            b=int(client.gdb("p/d signal_beat"))
            assert b>a,(a,b)
        progress()
        os.kill(app.pid,signal.SIGUSR1)
        until=time.monotonic()+2
        while int(client.gdb("p/d signal_count"))==0:
            assert time.monotonic()<until
            time.sleep(.02)
        os.kill(app.pid,signal.SIGUSR2)
        progress()
        assert not client.tool("status")["paused_threads"]
        paused=client.c(f"#include <aidbg.h>\nint main(void){{aidbg_pause(one({app.pid}),50){{return aidbg_tid();}}return 0;}}")
        assert_rc(paused,app.pid)
        progress()
        snapshot=client.web_snapshot(context=True)["result"]
        assert_raw_snapshot(snapshot)
        assert_resolved_capture(snapshot,client.web_snapshot(snapshot_id=snapshot["snapshotId"])["result"])
        progress()
        if lease:
            watch=client.c('#include <aidbg.h>\nint main(){aidbg_listen { aidbg_breakpoint("fixture_stop"){return 1;} aidbg_timeout(10000ms) { break; } }return 0;}',until="armed")
            assert watch["status"]=="armed",watch
            client.close()
            time.sleep(7)
            client.__init__(client_exe,socket,token,resume=True,web=True)
            closed=client.wait(watch["script_id"],result_wait_ms=500)
            assert closed["phase"]=="cancelled" and closed["restored"] and "C_DISCONNECTED" in closed["error"],closed
            progress()
        client.gdb("detach")
        assert "TracerPid:\t0\n" in Path(f"/proc/{app.pid}/status").read_text()
        assert app.poll() is None
    finally:
        app.kill()
        app.wait(timeout=3)
    print("Attach, progress, signal pass-through, short stop and detach passed")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client")
    parser.add_argument("server")
    parser.add_argument("fixtures", nargs="*")
    parser.add_argument("--sparse-elf-only", action="store_true",
                        help="Run the sparse core and ELF regressions without launching a debuggee")
    parser.add_argument("--lease", action="store_true")
    parser.add_argument("--known-issues", action="store_true",
                        help="Run the live session regressions without the sparse core tests")
    parser.add_argument("--cases", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--stripped")
    parser.add_argument("--debug-image")
    parser.add_argument("--cpp-types", action="append", default=[],
                        help="C++ standard-library fixture built from tests/session_stdlib.cc (repeatable)")
    args = parser.parse_args()
    if not args.fixtures and not args.sparse_elf_only:
        parser.error("at least one fixture is required")
    client_exe, server_exe = map(os.path.abspath, (args.client, args.server))
    fixtures = list(map(os.path.abspath, args.fixtures))
    if args.known_issues and args.sparse_elf_only:
        parser.error("Choose one test group")
    with tempfile.TemporaryDirectory(prefix="aidbg-session-") as tmp:
        directory = Path(tmp)
        socket = str(directory / "server #?.sock")
        with subprocess.Popen([server_exe, "--socket", socket, "--listen", "127.0.0.1:0", "--state-dir", tmp], stderr=subprocess.PIPE) as server:
            owned = {}
            client = None
            try:
                wait_for_socket(server, socket)
                token = "integration-session-" + os.urandom(16).hex()
                client = Client(client_exe, socket, token, web=True)
                address = server.stderr.readline().decode().strip().removeprefix("Listening on ")
                tcp = Client.__new__(Client)
                tcp.initialize(client_exe, socket)
                try:
                    connected = tcp.rpc("tools/call", name="connect", arguments=dict(endpoint="http://" + address, session=token, new_session=False, output_format="structured"))["structuredContent"]
                    assert connected["resumed"] and connected["session"] == token
                    assert tcp.tool("status")["server_version"] == client.tool("status")["server_version"]
                finally:
                    tcp.close()
                validate_shell(client)
                validate_sources(client,directory)
                if not args.sparse_elf_only:
                    for fixture in fixtures:
                        validate_native_gdb(client,fixture,owned)
                        validate_startup(client,fixture,owned)
                    validate_binary_layouts(client,fixtures[0],args,owned)
                    if args.cases:
                        validate_debug_cases(client,args.cases,owned)
                    validate_signal_decisions(client,fixtures[0])
                    validate_attach(client,fixtures[0],client_exe,socket,token,args.lease)
                    with TransportMock(directory/"transport.sock",socket) as proxy:
                        validate_transport_recovery(Client,proxy,socket,client_exe,fixtures[0])
                if not args.known_issues:
                    validate_sparse_elf(client,directory)
            finally:
                if client is not None:
                    client.close()
                server.terminate()
                for fd in owned.values():
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    finally:
                        os.close(fd)
                try:
                    _, stderr = server.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    server.kill()
                    _, stderr = server.communicate()
                if server.returncode or stderr:
                    print(stderr.decode())
                    assert server.returncode == 0, server.returncode
    print("MCP session integration passed")


if __name__ == "__main__":
    main()
