"""Compare human GDB source stepping with native GDB on disposable targets."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from server_fixture import wait_for_socket
from session import Client, await_state, web_call


def native(binary, start, commands):
    args = ["gdb", "-q", "-nx", "-batch", str(binary)]
    for command in ["set disable-randomization off", "set debuginfod enabled off",
                    f"tbreak {start}", "run", *commands,
                    'printf "STOP=%p,%d\\n", $pc, seen', 'frame']:
        args += ["-ex", command]
    text = subprocess.check_output(args, text=True, timeout=10, stderr=subprocess.STDOUT)
    match = re.search(r"STOP=(0x[0-9a-f]+),(\d+)", text)
    assert match, text
    return int(match[1], 16), int(match[2]), int(re.findall(r"at .*?\.c:(\d+)", text)[-1])


def web_gdb(client, command):
    reply=web_call(client,"gdb",command=command)
    return "\n".join(row["value"].get("text","") for row in reply["output"])


@contextmanager
def stopped(client,binary,start,full=False):
    pid=client.tool("run",path=str(binary),pause=True)["result"]["pid"]
    ext=".cc" if binary.name in ("exception","nested","multi") else ".c"
    try:
        if full:
            # Occupy the hardware bank so source stepping needs a fallback.
            base=int(client.gdb("p/x &main"),16)
            for i in range(4): web_gdb(client,f"hbreak *{hex(base+256+4*i)}")
        web_gdb(client,f"tbreak {binary.name}{ext}:{start}; continue")
        await_state(client,lambda s:pid in s["paused_threads"])
        yield
    finally:
        client.gdb("detach")


def location(client,binary):
    pc=int(client.gdb("p/x $pc"),16)
    text=client.gdb("bt 1")
    match=re.search(r"^#0 .*\.(?:c|cc):(\d+)",text,re.M)
    return pc, int(client.gdb("p/d seen")), int(match[1]) if match else None, text


def compare(client,binary,start,commands,expected,full=False):
    reference=native(binary,start,commands) if shutil.which("gdb") else None
    with stopped(client,binary,start,full):
        for command in commands: web_gdb(client,command)
        pc,seen,line,text=location(client,binary)
        got=(pc,seen,line)
        print(binary.name,start,commands,full,got,reference,flush=True)
        if reference:
            assert got==reference,(got,reference,text)
        elif binary.name=="opt" or (binary.name=="inline" and commands[-1]=="step"):
            name=subprocess.check_output(["addr2line","-f","-i","-e",binary,hex(pc)],text=True).splitlines()[0]
            assert name==("tail_c" if binary.name=="opt" else "bump") and seen==0,text
        else:
            assert line==expected,text


def transfer(client,binary,start,cmd,lines,full=False):
    with stopped(client,binary,start,full):
        web_gdb(client,cmd)
        at,seen,line,reply=location(client,binary)
        ext=".c" if binary.name=="jump" else ".cc"
        print("transfer",binary.name,start,cmd,reply,flush=True)
        expected = {7:("inner",0),16:("outer",52),22:("main",94)} if binary.name=="nested" else {}
        fn,value = expected.get(start,("main",0))
        assert fn in reply and seen==value,reply
        # GCC can attribute a landing pad's CET/BTI instruction to the
        # preceding block. Keep the actual stop PC for the GDB comparison.
        if ext==".cc" and line is not None and line not in lines:
            insn = subprocess.check_output(["objdump","-d",f"--start-address={at}",
                f"--stop-address={at+4}",binary],text=True)
            assert re.search(rf"^\s*{at:x}:.*\b(endbr64|bti)\b",insn,re.M), (insn,reply)
            loc = subprocess.check_output(["addr2line","-e",binary,hex(at+4)],text=True)
            line = int(loc.rsplit(":",1)[1].split()[0])
        # Clang may emit line 0 for the landing pad before the catch body.
        assert line in lines or (line is None and ext==".cc"),reply


def check(client, tmp):
    src = Path(__file__).parent/"source-step"
    for name, flags in [("probe",["-O0"]),("inline",["-O2"]),("opt",["-O2"]),("multi",["-O0"]),("exception",["-O0"]),("nested",["-O0"]),("jump",["-O0"]),("shared",["-O0","-pthread"])]:
        cpp = name in ("multi","exception","nested","shared")
        subprocess.run([os.environ.get("CXX","g++") if cpp else os.environ.get("CC","gcc"),
                        "-g","-no-pie",*flags,str(src/(name+(".cc" if cpp else ".c"))),"-o",str(tmp/name)],check=True)
    for start,cmd,line in [(15,"step",3),(16,"next",17),(18,"next",17),(18,"until",17),
                           (18,"until 20",20),(8,"until 9",9),(8,"until 11",20),(16,"until +1",17)]:
        compare(client,tmp/"probe",start,[cmd],line)
    compare(client,tmp/"probe",16,["step 2"],4)
    compare(client,tmp/"probe",16,["next 2"],18)
    compare(client,tmp/"probe",8,["until 9"],9,True)
    compare(client,tmp/"probe",8,["until 11"],20,True)
    for op in ["step","next","until"]:
        compare(client,tmp/"opt",7,[op],3)
    for op,line in [("step",3),("next",9)]:
        compare(client,tmp/"inline",7,["next",op],line)
    for start,cmd in [(14,"next"),(14,"ni"),(14,"until 15"),(8,"next"),(5,"finish"),(5,"step")]:
        transfer(client,tmp/"jump",start,cmd,[12],cmd=="until 15")
    # Exercise the second glibc entry that shares an early unwind hook
    # but restores the stack and performs the actual branch elsewhere.
    if "CS_GNU_LIBC_VERSION" in os.confstr_names and os.confstr("CS_GNU_LIBC_VERSION"):
        checked=tmp/"checked"/"jump"
        checked.parent.mkdir()
        subprocess.run([os.environ.get("CC","gcc"),"-g","-no-pie","-O0","-Dlongjmp=__longjmp_chk",
                        str(src/"jump.c"),"-o",str(checked)],check=True)
        transfer(client,checked,14,"next",[12])
    for start,cmd in [(7,"next"),(7,"until 8"),(7,"until"),(3,"finish")]:
        transfer(client,tmp/"exception",start,cmd,[9],cmd=="next")
    for start,line in [(22,23),(16,17),(7,9)]:
        transfer(client,tmp/"nested",start,"next",[line])
    with stopped(client,tmp/"multi",2):
        assert "Breakpoints:" not in client.gdb("info breakpoints")
        assert "multi.cc:3" in web_gdb(client,"next")
        assert "2 locations" in web_gdb(client,"break multi.cc:2")
        web_gdb(client,"continue")
        await_state(client,lambda s:s["paused_threads"])
        assert "multi.cc:2" in client.gdb("bt 1")
        assert "multi.cc:3" in web_gdb(client,"next")
    print("Source, recursion, tail calls, longjmp, C++ exception and template steps passed")


if __name__=="__main__":
    bins=Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as path:
        tmp=Path(path)
        socket=tmp/"source.sock"
        server=subprocess.Popen([bins/"aidbg-server","--socket",socket,"--state-dir",tmp])
        try:
            wait_for_socket(server,socket)
            client=Client(str(bins/"aidbg"),str(socket),os.urandom(20).hex(),web=True)
            try:
                check(client,tmp)
            finally:
                client.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
