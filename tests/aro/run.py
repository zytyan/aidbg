"""Build an isolated copy of Zig 0.15.2's Aro and run the opt-in engine probe."""
import difflib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[1]


def patch(src):
    # Fail if a toolchain update moves a hook. No edits to the installed compiler.
    hooks = {
        "SymbolStack.zig": [
            ("const prev = s.lookup(name, .vars) orelse s.lookup(name, .tags) orelse return null;",
             """if (@import("inject.zig").qualifiedType(name_tok)) return @import("inject.zig").lookup(p, name_tok, .typedef);
    const prev = s.lookup(name, .vars) orelse s.lookup(name, .tags) orelse
        return if (no_type_yet) null else @import("inject.zig").lookup(p, name_tok, .typedef);"""),
            ("const prev = (if (next_tok_id == .semicolon) s.get(name, .tags) else s.lookup(name, .tags)) orelse return null;",
             """const prev = (if (next_tok_id == .semicolon) s.get(name, .tags) else s.lookup(name, .tags)) orelse
        return if (next_tok_id == .semicolon or kind == .keyword_enum) null else
            @import("inject.zig").lookup(p, name_tok, if (kind == .keyword_struct) .@"struct" else .@"union");"""),
        ],
        "Parser.zig": [
            ("if (record_ty.hasField(field_name)) return;",
             """if (record_ty.hasField(field_name)) return;
    if (try @import("inject.zig").field(p, record_ty, field_name_tok)) return;"""),
            ("init_d.initializer = init_list_expr;",
             """init_d.initializer = init_list_expr;
        try init_list_expr.saveValue(p);"""),
        ],
        "Type.zig": [
            ("pub fn alignof(ty: Type, comp: *const Compilation) u29 {",
             """pub fn alignof(ty: Type, comp: *const Compilation) u29 {
    if (ty.getRecord()) |rec| @import("inject.zig").alignment(rec, comp.gpa);"""),
        ],
        "record_layout.zig": [
            ("fn computeLayout(ty: Type, comp: *const Compilation) TypeLayout {",
             """fn computeLayout(ty: Type, comp: *const Compilation) TypeLayout {
    if (ty.getRecord()) |rec| @import("inject.zig").alignment(rec, comp.gpa);"""),
        ],
    }
    for path, edits in hooks.items():
        file = src / "aro" / path
        old = new = file.read_text()
        for before, after in edits:
            assert new.count(before) == 1, (path, before)
            new = new.replace(before, after)
        print("".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), path, path, n=0)))
        file.write_text(new)
    shutil.copy(here / "inject.zig", src / "aro")
    # The adapter lives inside the local Aro module to access its internal types.
    with (src / "aro.zig").open("a") as f:
        f.write('\npub const inject = @import("aro/inject.zig");\n')


def stress(worker):
    def attempt(payload):
        result = subprocess.run([worker], input=struct.pack("<I",len(payload))+payload,
                                capture_output=True,timeout=7)
        return result.returncode, result.stdout, result.stderr
    bomb = b"#define F0 1+1\n" + b"".join(
        f"#define F{i} F{i-1}+F{i-1}\n".encode() for i in range(1,25))
    for source,reason in [
        (b" "*32769, b"InputLimit"),
        (b"int f(void){return "+b"("*13000+b"42"+b")"*13000+b";}\n", b"NestingLimit"),
        (bomb+b"int f(void){return F24;}\n", b"OutOfMemory"),
    ]:
        status,out,err = attempt(source)
        assert status != 0 and not out and reason in err, (status,out[:120],err[:120])
        print("rejected",reason.decode())
        assert attempt(b"int f(void) {return 7;}\n") == (0,b"fn f\nconst 7\nret\n",b"")


def main():
    if subprocess.check_output(["zig", "version"], text=True).strip() != "0.15.2":
        raise SystemExit("This probe targets Zig 0.15.2")
    lib = Path(shutil.which("zig")).resolve().parent / "lib/compiler/aro"
    with tempfile.TemporaryDirectory(prefix="aidbg-aro-") as temp:
        work = Path(temp)
        src = work / "aro"
        shutil.copytree(lib, src)
        patch(src)
        worker = work / "worker"
        fixture = work / "fixture"
        subprocess.run(["zig", "build-exe", "-O", "ReleaseSafe", "-fstrip", "-lc",
                        "--global-cache-dir", str(root / "target" / "aro-cache"),
                        "-target", "native-linux-musl", str(here / "sandbox.c"),
                        "--dep", "aro", f"-Mroot={here / 'main.zig'}", f"-Maro={src / 'aro.zig'}",
                        f"-femit-bin={worker}"], cwd=work, check=True)
        print(f"worker {worker.stat().st_size} bytes", flush=True)
        stress(worker)
        wide = work / "wide.h"
        wide.write_text("struct alignas(8) Wide {\n" + "".join(
            f"unsigned f{i};\n" for i in range(2048)) + "};\nWide wide;\n")
        subprocess.run(["g++", "-std=c++17", "-gdwarf-5", "-O0", "-include", str(wide), str(here / "fixture.cc"),
                        "-o", str(fixture)], check=True)
        subprocess.run(["cargo", "test", "--locked", "--offline", "-p", "aidbg-engine", "--lib",
                        "aro_probe::", "--", "--ignored", "--nocapture"], check=True, cwd=root,
                       env=dict(os.environ, ARO_WORKER=str(worker), ARO_FIXTURE=str(fixture)))


if __name__ == "__main__":
    main()
