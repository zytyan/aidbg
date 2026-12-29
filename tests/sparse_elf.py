#!/usr/bin/env python3
"""Generate sparse ELF64 fixtures for the debugger's offline regression test."""

import argparse
import json
from pathlib import Path
import platform
import struct

HIGH_OFFSET = 1 << 40
HIGH_ADDRESS = 1 << 41
LOAD_OFFSET = 1 << 32
STORED = HIGH_OFFSET - LOAD_OFFSET + 4096
BASE = 0x400000
ENTRY = BASE + 0x100
MARKER = b"SPARSE64"
BUILD_ID = b"aidbg-test-fixture!!"


def elf_header(kind, programs, *, sections=0, shoff=0, shstrndx=0):
    machine = {"x86_64": 62, "aarch64": 183}[platform.machine()]
    return struct.pack(
        "<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", kind, machine, 1,
        ENTRY if kind == 2 else 0, 64 if programs else 0, shoff, 0, 64,
        56 if programs else 0, programs, 64 if sections else 0, sections, shstrndx,
    )


def program(kind, flags, offset, address, size, extent, align=4096):
    return struct.pack("<IIQQQQQQ", kind, flags, offset, address, 0, size, extent, align)


def note(owner, kind, desc):
    return (struct.pack("<III", len(owner), len(desc), kind)
            + owner + b"\0" * (-len(owner) % 4) + desc + b"\0" * (-len(desc) % 4))


BUILD_NOTE = note(b"GNU\0", 3, BUILD_ID)


def write_at(file, offset, data):
    file.seek(offset)
    file.write(data)


def make_core(path, *, optional_notes=False):
    note_offset = 0x2000
    unknown_size = 1 << 30
    unknown = struct.pack("<III", 4, unknown_size, 12345) + b"TEST"
    notes = (note(b"CORE\0", 1, b"short PRSTATUS")
             + note(b"AIDBG\0", 1, b"{bad json")
             + note(b"CORE\0", 3, bytes(24) + struct.pack("<I", 17)))
    programs = [
        program(1, 5, 0x1000, BASE, 0x1000, 0x1000),
        program(1, 6, LOAD_OFFSET, HIGH_ADDRESS, STORED, STORED + 4096),
    ]
    if optional_notes:
        programs.append(program(4, 0, note_offset, 0, len(unknown) + unknown_size + len(notes), 0))
    with path.open("xb") as file:
        file.write(elf_header(4, len(programs)) + b"".join(programs))
        write_at(file, 0x1040, BUILD_NOTE)
        if optional_notes:
            write_at(file, note_offset, unknown)
            write_at(file, note_offset + len(unknown) + unknown_size, notes)
        write_at(file, HIGH_OFFSET + 16, MARKER + b"\xb6")
        file.truncate(LOAD_OFFSET + STORED)


def make_executable(path, name):
    text = {"x86_64": b"\xc3", "aarch64": b"\xc0\x03\x5f\xd6"}[platform.machine()]
    strtab = b"\0" + name.encode() + b"\0"
    symtab = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 2, ENTRY, len(text))
    names = b"\0.note.gnu.build-id\0.text\0.symtab\0.strtab\0.shstrtab\0.bss\0"
    strings_at = HIGH_OFFSET + 4090
    symbols_at = HIGH_OFFSET + 8192
    names_at = HIGH_OFFSET + 12288
    headers_at = HIGH_OFFSET + 16384

    def section(name, kind, flags, address, offset, size, *, link=0, info=0, align=1, entsize=0):
        return struct.pack("<IIQQQQIIQQ", names.index(name + b"\0"), kind, flags,
                           address, offset, size, link, info, align, entsize)

    sections = [
        bytes(64),
        section(b".note.gnu.build-id", 7, 2, BASE + 0x40, 0x1040, len(BUILD_NOTE), align=4),
        section(b".text", 1, 6, ENTRY, 0x1100, len(text), align=4),
        section(b".symtab", 2, 0, 0, symbols_at, len(symtab), link=4, info=1, align=8, entsize=24),
        section(b".strtab", 3, 0, 0, strings_at, len(strtab)),
        section(b".shstrtab", 3, 0, 0, names_at, len(names)),
        section(b".bss", 8, 3, BASE + 0x1000, 0x2000, 0x200),
    ]
    with path.open("xb") as file:
        file.write(elf_header(2, 2, sections=len(sections), shoff=headers_at, shstrndx=5))
        file.write(program(1, 5, 0x1000, BASE, 0x1000, 0x1200))
        file.write(program(4, 4, 0x1040, BASE + 0x40, len(BUILD_NOTE), len(BUILD_NOTE), align=4))
        write_at(file, 0x1040, BUILD_NOTE)
        write_at(file, 0x1100, text)
        write_at(file, strings_at, strtab)
        write_at(file, symbols_at, symtab)
        write_at(file, names_at, names)
        write_at(file, headers_at, b"".join(sections))


def generate(directory):
    core = directory / "memory.core"
    partial = directory / "optional-notes.core"
    executable = directory / "sparse-executable.elf"
    debug = directory / "sparse-symbols.debug"
    make_core(core)
    make_core(partial, optional_notes=True)
    make_executable(executable, "sparse_main")
    make_executable(debug, "sparse_external")
    for path in (core, partial, executable, debug):
        stat = path.stat()
        assert stat.st_size > HIGH_OFFSET and stat.st_blocks * 512 < (1 << 20), stat
    return core, partial, executable, debug


def make_btf(directory):
    names = b"\0u32\0node\0next\0flags\0"
    def header(name, kind, size_or_type, count=0, *, flag=False):
        return struct.pack("<III", names.index(name + b"\0"),
                           kind << 24 | count | int(flag) << 31, size_or_type)
    types = (header(b"u32", 1, 4) + struct.pack("<I", 32)
             + header(b"", 2, 3)
             + header(b"node", 4, 16, 2, flag=True)
             + struct.pack("<III", names.index(b"next"), 2, 0)
             + struct.pack("<III", names.index(b"flags"), 1, 64 | 3 << 24))
    raw = struct.pack("<HBBIIIII", 0xeb9f, 1, 0, 24, 0, len(types), len(types), len(names)) + types + names
    raw_path = directory / "types.btf"
    raw_path.write_bytes(raw)

    elf_path = directory / "types.elf"
    section_names = b"\0.BTF\0.shstrtab\0"
    with elf_path.open("xb") as file:
        file.write(elf_header(1, 0, sections=3, shoff=4096, shstrndx=2))
        file.write(raw + section_names)
        write_at(file, 4096, bytes(64))
        for name, kind, offset, size in [(1, 1, 64, len(raw)), (6, 3, 64 + len(raw), len(section_names))]:
            file.write(struct.pack("<IIQQQQIIQQ", name, kind, 0, 0, offset, size, 0, 0, 1, 0))
    return raw_path, elf_path

def validate_core_scripts(client, directory, core):
    marker = HIGH_ADDRESS + HIGH_OFFSET + 16 - LOAD_OFFSET
    raw, elf = make_btf(directory)
    replacement = directory / "replacement.btf"
    changed = bytearray(raw.read_bytes())
    struct.pack_into("<I", changed, 24 + 16 + 12 + 8, 24)
    replacement.write_bytes(changed)
    for btf, size in [(raw,16), (replacement,24), (elf,16)]:
        info = client.tool("core_open", path=str(core), btf=str(btf))["result"]
        assert info["btf"]["type_count"] == 3, info
        reader = f"""
            int main(void) {{
                const struct node *p = (const struct node *){hex(marker)}UL;
                return sizeof(*p) * 100 + p->flags;
            }}
        """
        reply = client.c(reader)
        assert reply["rc"] == size * 100 + 6, reply
        local = client.c(f"""
            int main(void) {{
                const node *p = (const node *){hex(marker)}UL;
                unsigned values[2] = {{sizeof(*p),p->flags}};
                const char *label = values[1] ? "set" : "clear";
                return values[0] * 100 + values[1] + (label[0] == 's');
            }}
        """)
        assert local["rc"]==size*100+7 and local["role"]=="reader",local
        assert local["map_us"]==local["shared_read"]==local["shared_written"]==0,local
        local=client.c(f"""#include <string.h>
            #include <stdlib.h>
            int main(void) {{
                const node *p = (const node *){hex(marker)}UL;
                char buf[16];
                snprintf(buf,sizeof buf,"val=%u",(unsigned)p->flags);
                return strncmp(buf,"val=",4) ? -1 : atoi(strchr(buf,'=')+1);
            }}""")
        assert local["rc"]==6 and not local["calls"]["dispatched"] and not local["map_us"],local
        forced=client.c('#include <stdlib.h>\nint main(void){return aidbg_run_in_target(atoi("37"));}',invalid=True)
        assert "C_CORE_READ_ONLY" in forced["error"] and not forced["calls"]["dispatched"],forced
        query=client.c("""#include <aidbg.h>
            int main(void) {
                aidbg_foreach(t in aidbg_threads()) { return 1; }
                return aidbg_gdb("show architecture; info types ^node$; ptype /o struct node");
            }""")
        assert query["rc"]==0 and not query["pauses"]["new_stops"],query
        layout="".join(r["text"] for r in query["records"] if r["kind"]=="stdout")
        architecture=client.gdb("show architecture").strip()
        expected="aarch64" if platform.machine()=="aarch64" else "i386:x86-64"
        assert expected in architecture and architecture in layout,(architecture,layout)
        assert "+8:0 | 4" in layout and f"total size: {size} bytes" in layout,layout
        names=client.gdb("info types ^node$").strip()
        assert "node (BTF," in names and names in layout,layout
        gdb_layout=client.gdb("ptype /o struct node").strip()
        assert gdb_layout and gdb_layout in layout,(gdb_layout,layout)

    bad = directory / "malformed.btf"
    bad.write_bytes(raw.read_bytes()[:-1])
    assert client.tool("core_open",path=str(core),btf=str(bad),error=True)["error"]
    assert client.c(reader)["rc"] == 1606
    layout = """#include <stddef.h>
    struct Link { struct Link *next, *prev; };
    int main(void) { return sizeof(struct Link) + offsetof(struct Link, prev); }
    """
    assert client.c(layout)["rc"]==24
    # Only readers can run against a core, including one with no saved threads.
    for source in ["int published = 1;", "extern int foo(void); int main(void){return foo();}",
                   "#include <aidbg.h>\nint main(void){aidbg_pause(all,10){}return 0;}",
                   '#include <aidbg.h>\nint main(void){return aidbg_gdb("info signals SIGUSR1");}']:
        failed = client.c(source,invalid=True)
        expected = "C_LIVE_REQUIRED" if "aidbg_" in source else "C_CORE_READ_ONLY"
        assert expected in failed["error"] and failed["restored"],failed
    pending = client.c("int main(void){for(;;){}}",result_wait_ms=0)
    assert not pending["terminal"], pending
    expired = client.tool("script_wait",script_id=pending["script_id"],result_wait_ms=5000,error=True)["result"]
    assert expired["terminal"] and "execution budget" in expired["error"], expired
    assert client.c(reader)["rc"] == 1606


def validate_elf_metadata(client, directory):
    # Extended phnum uses sh_info in section zero. A zeroed PRSTATUS is
    # modeled on kcore, but the fixture is an ordinary file.
    record = note(b"CORE\0", 1, bytes(144))
    core_path = directory / "kcore"
    loads = (program(1, 4, 0x1000, HIGH_ADDRESS, 8, 32),
             program(4, 0, 0x2000, 0, len(record) + 12, 0, align=4))
    header = elf_header(4, 0xffff, sections=1, shoff=176)
    first_section = bytearray(64)
    struct.pack_into("<I", first_section, 44, len(loads))
    with core_path.open("xb") as file:
        file.write(header + b"".join(loads) + first_section)
        write_at(file, 0x1000, b"recorded")
        write_at(file, 0x2000, record + struct.pack("<III", 8, 128, 42))
    result = client.tool("core_open", path=str(core_path))["result"]
    summary = result["elf"]
    assert summary["source"] == "file" and summary["section_table"] == "present", summary
    assert summary["program_headers"] == 2 and summary["note_records"] == 1, summary
    assert summary["section_headers"] == 1 and summary["sections"] == 0, summary
    assert summary["note_scan"] == "partial" and summary["thread_registers"] == "unavailable", summary
    assert any(w["code"] == "CORE_NOTE_UNAVAILABLE" for w in result["warnings"]), result
    status = client.tool("status")
    assert status["elf"] == summary, status
    assert client.c(f"int main(void){{return *(unsigned char*){hex(HIGH_ADDRESS)}UL;}}")["rc"]==ord("r")
    assert "C_READ" in client.c(f"int main(void){{return *(unsigned char*){hex(HIGH_ADDRESS+8)}UL;}}",invalid=True)["error"]


def validate(client, directory):
    core, partial, executable, debug = generate(directory)
    validate_elf_metadata(client, directory)
    info = client.tool("core_open", path=str(core))["result"]
    assert info["threads"] == 0, info
    assert int(info["captured_bytes"]) == STORED + 4096, info
    assert int(info["mapped_bytes"]) == STORED + 8192, info
    assert "NO_THREAD_REGISTERS" in {warning["code"] for warning in info["warnings"]}, info
    snapshot = client.web_snapshot(danger_resolve_symbols_while_paused=True)["result"]
    assert snapshot["threads"] == [] and len(snapshot["mappings"]) == 2, snapshot

    marker = HIGH_ADDRESS + HIGH_OFFSET + 16 - LOAD_OFFSET
    probe = f"""#include <stdio.h>
    int main(void) {{
        const unsigned char *p = (const unsigned char *){hex(marker)}UL;
        for (int i=0;i<8;i++) printf("%c",p[i]);
        return *(const unsigned long *){hex(HIGH_ADDRESS)}UL != 0;
    }}"""
    result = client.c(probe)
    assert result["rc"]==0 and "".join(r["text"] for r in result["records"] if r["kind"]=="stdout")==MARKER.decode(), result
    failed = client.c(f"int main(void){{return *(char*){hex(HIGH_ADDRESS+STORED)}UL;}}",invalid=True)
    assert "C_READ" in failed["error"] and failed["terminal"],failed

    validate_core_scripts(client, directory, core)

    info = client.tool("core_open", path=str(partial), executable=str(executable),
                       debug_symbols=str(debug))["result"]
    assert info["threads"] == 0 and info["symbol_match"] == "matched", info
    issues = [warning["message"] for warning in info["warnings"]
              if warning["code"] == "CORE_NOTE_UNAVAILABLE"]
    assert len(issues) == 2 and any("NT_PRSTATUS" in issue for issue in issues), info
    for name in ("sparse_main","sparse_external"):
        row=client.gdb("p/x &"+name)
        assert hex(ENTRY) in row,row

    # Capture the build ID but omit the instruction. A branch in the matching
    # ELF gives both a known instruction and a known reference address.
    fallback = directory / "missing-code.core"
    with fallback.open("wb") as file:
        file.write(elf_header(4, 1) + program(1, 5, 0x1000, BASE, 0x100, 0x1000))
        write_at(file, 0x1040, BUILD_NOTE)
        file.truncate(0x1100)
    branch = {"x86_64": bytes.fromhex("eb 02"), "aarch64": bytes.fromhex("01 00 00 14")}[platform.machine()]
    with executable.open("r+b") as file:
        write_at(file, 0x1100, branch)
    client.tool("core_open", path=str(fallback), executable=str(executable))
    decoded=client.gdb(f"x/i {hex(ENTRY)}")
    assert hex(ENTRY+4) in decoded, decoded

    code_core = directory / "code.core"
    nop = {"x86_64": b"\x90", "aarch64": bytes.fromhex("1f 20 03 d5")}[platform.machine()]
    instructions = nop * 1024
    if platform.machine()=="x86_64":
        instructions += b"\x06"  # Invalid in long mode.
    with code_core.open("wb") as file:
        file.write(elf_header(4, 1)
                   + program(1, 5, 0x1000, BASE, len(instructions), len(instructions)))
        write_at(file, 0x1000, instructions)
    client.tool("core_open", path=str(code_core))
    decoded=client.gdb(f"x/64i {hex(BASE)}")
    assert decoded.count("nop")==64,decoded
    if platform.machine()=="x86_64":
        bad=hex(BASE+1024)
        reply=client.gdb(f"x/4i {bad}; x")
        assert "instruction boundary" in reply and f"disassemble {bad}" in reply,reply
        assert hex(BASE+64) in reply and "nop" in reply,reply

    empty = directory / "header-only.core"
    empty.write_bytes(elf_header(4, 0))
    info = client.tool("core_open", path=str(empty), executable=str(executable))["result"]
    assert info["captured_bytes"] == "0" and info["symbol_match"] == "unavailable", info
    assert "EXECUTABLE_UNVERIFIED" in {warning["code"] for warning in info["warnings"]}, info

    truncated = directory / "truncated.core"
    make_core(truncated)
    with truncated.open("r+b") as file:
        file.truncate(LOAD_OFFSET + STORED - 1)
    reply = client.tool("core_open", path=str(truncated), error=True)
    assert "truncated ELF core load segment" in json.dumps(reply), reply
    print("Sparse ELF, core boundaries, read-only C, BTF replacement and disassembly passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    for fixture in generate(args.directory):
        print(fixture)
