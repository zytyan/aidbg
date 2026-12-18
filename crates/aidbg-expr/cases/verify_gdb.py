"""Native GDB oracle for curated cases and optionally sanitized read probes."""
import gdb
import os
import re

def check():
    if not gdb.selected_inferior().pid:
        raise RuntimeError("fixture did not reach the breakpoint")
    seen = set()
    failures = 0
    with open(os.environ["EXPR_CASES"], encoding="utf-8") as cases:
        next(cases)
        for line in cases:
            ident, mode, command, expected = line.rstrip("\n").split("\t")
            assert ident not in seen and mode in {"read", "deny", "allow", "unevaluated"}
            seen.add(ident)
            gdb.execute("set may-call-functions " + ("on" if mode in {"allow", "unevaluated"} else "off"))
            before = int(gdb.parse_and_eval("visits"))
            try:
                text = gdb.execute(command, to_string=True)
                text = re.sub(r"^\$[0-9]+ = ", "", text)
            except gdb.error as error:
                text = "ERROR " + str(error)
            text = " ".join(text.split())
            diff = int(gdb.parse_and_eval("visits")) - before
            if os.environ.get("EXPR_VERBOSE") == "1":
                print(f"{ident} {mode} visits +{diff} {text}")
            if diff != int(mode == "allow") or not re.fullmatch(expected, text):
                print(f"{ident} {command} => {text!r} visits +{diff}")
                failures += 1
    assert seen and not failures, (len(seen), failures)
    if os.path.basename(os.environ["EXPR_CASES"]) == "c.tsv":
        import sys
        sys.path.insert(0,os.path.dirname(os.environ["EXPR_CASES"]))
        from command_cases import verify_commands
        gdb.execute("set may-call-functions off")
        verify_commands(lambda cmd: gdb.execute(cmd, to_string=True))
        print("Verified GDB command blocks, convenience variables and history")
    print(f"Verified {len(seen)} cases using GDB {gdb.VERSION}")

try:
    check()
except Exception as error:
    print("GDB verification failed", repr(error))
    gdb.execute("quit 1")

def history():
    import sys
    folder = os.path.dirname(os.environ["EXPR_CASES"])
    sys.path.insert(0,folder)
    from history import probe
    import hashlib
    with open(os.path.join(folder,"observed.tsv"),"rb") as source:
        if hashlib.sha256(source.read()).hexdigest()!="f920e7e7283d2d710965de6d6e1fb56f6e4d4639307d3d532d968db5d69b047a":
            raise ValueError("review new historical inputs and update the read-only probe allowlist first")
    gdb.execute("set may-call-functions off")
    gdb.execute("set print elements 32")
    gdb.execute("set $i=1")
    gdb.execute("set $p=&first")
    before = int(gdb.parse_and_eval("visits"))
    count = 0
    with open(os.path.join(folder,"observed.tsv")) as rows, open(os.environ["EXPR_HISTORY"],"w") as out:
        next(rows)
        for row in rows:
            ident, entry, _, _, _, text = row.rstrip("\n").split("\t")
            cmd = probe(entry,text)
            assert not re.search(r'[;\r\n\x00`]|\+\+|--',cmd),cmd
            assert not re.search(r'(?<![!<>=])=(?!=)',re.sub(r'"[^"]*"','',cmd)),cmd
            if cmd.startswith("printf "):
                assert re.fullmatch(r'printf "[^"%]*(?:%[0-9.l]*[sdiupx][^"%]*)*",.*',cmd),cmd
            try:
                answer = gdb.execute(cmd, to_string=True)
                answer = re.sub(r"^\$[0-9]+ = ", "", answer)
            except gdb.error as error:
                answer = "ERROR "+str(error)
            out.write(ident+"\t"+" ".join(answer.split())[:32768]+"\n")
            count+=1
    assert before==int(gdb.parse_and_eval("visits")) and count==485
    print("Native read-only history probes:",count)

if os.environ.get("EXPR_HISTORY") and os.environ["EXPR_CASES"].endswith("/c.tsv"):
    try:
        history()
    except Exception as exc:
        print("Historical probe failed",repr(exc))
        gdb.execute("quit 1")
