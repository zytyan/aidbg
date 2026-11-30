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


def program(kind, flags, offset, address, size, extent):
    return struct.pack("<IIQQQQQQ", kind, flags, offset, address, 0, size, extent, 4096)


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
        write_at(file, HIGH_OFFSET + 16, MARKER)
        file.truncate(LOAD_OFFSET + STORED)


def make_executable(path, name):
    text = {"x86_64": b"\xc3", "aarch64": b"\xc0\x03\x5f\xd6"}[platform.machine()]
    strtab = b"\0" + name.encode() + b"\0"
    symtab = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 2, ENTRY, len(text))
    names = b"\0.note.gnu.build-id\0.text\0.symtab\0.strtab\0.shstrtab\0"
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
    ]
    with path.open("xb") as file:
        file.write(elf_header(2, 1, sections=len(sections), shoff=headers_at, shstrndx=5))
        file.write(program(1, 5, 0x1000, BASE, 0x1000, 0x1000))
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


def validate(client, directory):
    core, partial, executable, debug = generate(directory)
    info = client.tool("core_open", path=str(core))["result"]
    assert info["threads"] == 0, info
    assert int(info["captured_bytes"]) == STORED + 4096, info
    assert int(info["mapped_bytes"]) == STORED + 8192, info
    assert "NO_THREAD_REGISTERS" in {warning["code"] for warning in info["warnings"]}, info
    snapshot = client.tool("snapshot", sync_symbols=True)["result"]
    assert snapshot["threads"] == [] and len(snapshot["mappings"]) == 2, snapshot

    read_probe = f"""
        const marker = dbg.memory.readBytes({HIGH_ADDRESS + HIGH_OFFSET + 16 - LOAD_OFFSET}n, {len(MARKER)});
        const hole = dbg.memory.readBytes({HIGH_ADDRESS}n, {len(MARKER)});
        let missing = false;
        try {{ dbg.memory.readBytes({HIGH_ADDRESS + STORED}n, 1); }} catch {{ missing = true; }}
        console.log(dbg.threads().length, Array.from(marker).join(","), hole.every(x => x === 0), missing);
    """
    expected = [0, ",".join(map(str, MARKER)), True, True]
    reply = client.script(read_probe)
    assert any(row["value"].get("values") == expected for row in reply["output"]), reply

    info = client.tool("core_open", path=str(partial), executable=str(executable),
                       debug_symbols=str(debug))["result"]
    assert info["threads"] == 0 and info["symbol_match"] == "matched", info
    issues = [warning["message"] for warning in info["warnings"]
              if warning["code"] == "CORE_NOTE_UNAVAILABLE"]
    assert len(issues) == 2 and any("NT_PRSTATUS" in issue for issue in issues), info
    reply = client.script(f"""
        const main = await dbg.getSymbol("sparse_main");
        const external = await dbg.getSymbol("sparse_external");
        console.log(dbg.pid, main?.address === {ENTRY}n, external?.address === {ENTRY}n);
    """)
    assert any(row["value"].get("values") == [17, True, True] for row in reply["output"]), reply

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    for fixture in generate(args.directory):
        print(fixture)
