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


def probe_values(reply):
    return [row["value"]["values"] for row in reply["output"] if row["value"]["kind"] == "console"]


def validate_core_scripts(client, directory, core):
    marker = HIGH_ADDRESS + HIGH_OFFSET + 16 - LOAD_OFFSET
    raw, elf = make_btf(directory)
    info = client.tool("core_open", path=str(core), btf=str(raw))["result"]
    assert info["btf"]["type_count"] == 3, info
    assert any("m.cdef" in (row.get("hint") or "") for row in info["warnings"]), info
    reply = client.script(f"""
        const at = {marker}n;
        const start = at - 65534n;
        const bytes = dbg.memory.readBytes(at - 2n * 1024n * 1024n, 2 * 1024 * 1024 + 8);
        const buffer = new Uint8Array(12);
        const count = dbg.memory.readBytesInto(buffer.subarray(2, 10), at);
        const matches = dbg.memory.search("SPARSE64", start, start + 4n * 1024n * 1024n);
        const noMatch = dbg.memory.search("SPARSE65", at - 4n * 1024n * 1024n, at);
        const excludesEnd = dbg.memory.search("SPARSE64", start, at + 7n);
        console.log(bytes[bytes.length - 8], count, buffer[1], buffer[2], buffer[9], buffer[10],
            matches.length === 1 && matches[0] === at, noMatch.length, excludesEnd.length);
        const Node = m.fromBtf("struct node");
        const node = Node.at(at);
        const next = node.next.$deref();
        console.log(Node.$size, node.flags.$read(), typeof next.flags.$read);
        dbg.setScriptHeapLimit(64 * 1024 * 1024);
    """)
    assert probe_values(reply) == [[83, 8, 0, 83, 52, 0, True, 0, 0], [16, 6, "function"]], reply
    client.script(f"""
        m.cdef("struct DList {{struct DList *next, *prev;}};");
        export const someCustomVar = m.DList.at({marker}n);
    """)
    reuse = client.script(f"""
        const node = m.DList.at({marker}n);
        console.log(node.next.$read() === $.someCustomVar.next.$read());
    """)
    assert probe_values(reuse) == [[True]], reuse
    attach = client.script(f"""
        console.log(dbg.scriptHeap().limit_bytes);
        console.log(dbg.attachBtf({json.dumps(str(elf))}).type_count);
    """)
    assert probe_values(attach) == [[64 * 1024 * 1024], [3]], attach
    imported = client.script("""
        m.cdef(`
            struct Link { struct Payload *payload; };
            struct Payload { struct Link *link; int code; };
            struct Container { struct node n; };
        `);
        console.log(m.node.$size, m.Container.$size, m.Link.field("payload").pointee().$size);
    """)
    assert probe_values(imported) == [[16, 16, 16]], imported
    replacement = directory / "replacement.btf"
    changed = bytearray(raw.read_bytes())
    struct.pack_into("<I", changed, 24 + 16 + 12 + 8, 24)
    replacement.write_bytes(changed)
    swapped = client.script(f"""
        dbg.attachBtf({json.dumps(str(replacement))});
        const layout = (await m.resolve("node"));
        console.log(layout.$size);
        dbg.attachBtf({json.dumps(str(elf))});
    """)
    assert probe_values(swapped) == [[24]], swapped
    stale = client.tool("script_run", src="console.log(m.Container.$size)", result_wait_ms=5000)
    assert stale["result"]["status"] == "check_failed", stale
    bad = directory / "malformed.btf"
    bad.write_bytes(raw.read_bytes()[:-1])
    failed_attach = client.script(f"""
        try {{ dbg.attachBtf({json.dumps(str(bad))}); }} catch {{ console.log((await m.resolve("node")).$size); }}
    """)
    assert probe_values(failed_attach) == [[16]], failed_attach

    submitted = client.tool("script_run", result_wait_ms=10, src="""
        const until = Date.now() + 2200;
        while (Date.now() < until) {}
        console.log("finished synchronous core script");
    """)["result"]
    assert submitted["status"] == "wait_timeout", submitted
    script_id = submitted["script_id"]
    for _ in range(40):
        assert client.tool("script_wait", script_id=script_id, result_wait_ms=10)["result"]["status"] == "wait_timeout"
    completed = client.tool("script_wait", script_id=script_id, result_wait_ms=5000)
    assert completed["result"]["status"] == "completed", completed
    assert probe_values(completed) == [["finished synchronous core script"]], completed

    client.script("dbg.setScriptHeapLimit(8 * 1024 * 1024);")
    failed = client.tool("script_run", result_wait_ms=5000, src=f"console.log(dbg.memory.readBytes({marker}n - 16n * 1024n * 1024n, 16 * 1024 * 1024).length);")
    detail = next(row["value"]["diagnostic"] for row in failed["output"] if row["value"]["kind"] == "script_error")
    assert detail["code"] == "SCRIPT_OUT_OF_MEMORY" and detail["limit_bytes"] == 8 * 1024 * 1024, failed
    assert "server_available_bytes" in detail and "additional_bytes" in detail, detail
    client.script("dbg.setScriptHeapLimit(96 * 1024 * 1024);")



def validate_watchdog(client):
    for code, phase in [("", "top_level"), ("await Promise.resolve();", "continuation")]:
        reply = client.tool("script_run", result_wait_ms=5000, src=code + """
            const until = Date.now() + 3000;
            while (Date.now() < until) {}
        """)
        assert reply["result"]["status"] == "failed", reply
        detail = next(row["value"].get("diagnostic") for row in reply["output"]
                      if row["value"]["kind"] == "script_error")
        assert detail and detail["code"] == "SCRIPT_EXECUTION_LIMIT", reply
        assert detail["limit_ms"] == 2000 and detail["elapsed_ms"] >= 2000, detail
        assert detail["bytes_read"] == 0 and detail["phase"] == phase, detail



def validate_elf_metadata(client, directory, executable):
    def elf(**options):
        return client.elf(**options)

    path = str(executable)
    summary = elf(path=path)
    assert summary["elf_type"] == "ET_EXEC" and summary["load_segments"] == 1, summary
    assert summary["note_records"] == summary["note_segments"] == 1, summary
    assert summary["build_id"] == BUILD_ID.hex() and summary["symtab_section"], summary
    notes = elf(path=path, view="notes", name="GNU", type="NT_GNU_BUILD_ID")
    assert notes["total"] == 1 and notes["items"][0]["decode_state"] == "decoded", notes
    bss = elf(path=path, view="sections", name=".bss")["items"][0]
    assert bss["file_state"] == "no_file_bytes" and bss["file_offset"] is None, bss
    sections = elf(path=path, view="sections", type="SHT_STRTAB", limit=1)
    assert sections["total"] == 2 and sections["next_offset"] == 1, sections
    next_page = elf(path=path, view="sections", type="SHT_STRTAB", offset=1, limit=1)
    assert next_page["next_offset"] is None and next_page["items"][0]["name"] == ".shstrtab", next_page
    location = elf(path=path, view="address", address=hex(BASE + 0x1000))
    assert location["items"][0]["state"] == "zero_fill", location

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
    assert status["elf"] == summary == elf(), status
    assert isinstance(status["result"], str) and "1 load segments" in status["result"], status
    notes = elf(view="notes")
    assert notes["note_scan"] == "partial" and notes["items"][0]["decode_state"] == "unavailable", notes
    tail = elf(view="address", address=hex(HIGH_ADDRESS + 8))
    assert tail["items"][0]["state"] == "not_captured", tail
    script = client.script(f"""
        const summary = dbg.elfInfo();
        const saved = dbg.elfInfo({{view: "address", address: {HIGH_ADDRESS}n}});
        console.log(summary.load_segments, saved.items[0]?.file_offset);
    """)
    assert probe_values(script) == [[1, "0x1000"]], script


def validate(client, directory):
    validate_watchdog(client)
    core, partial, executable, debug = generate(directory)
    validate_elf_metadata(client, directory, executable)
    info = client.tool("core_open", path=str(core))["result"]
    assert info["threads"] == 0, info
    assert int(info["captured_bytes"]) == STORED + 4096, info
    assert int(info["mapped_bytes"]) == STORED + 8192, info
    assert "NO_THREAD_REGISTERS" in {warning["code"] for warning in info["warnings"]}, info
    second_load = client.elf(view="segments", type="PT_LOAD", limit=1, offset=1)
    assert second_load["items"][0]["file_offset"] == hex(LOAD_OFFSET), second_load
    file_location = client.elf(view="address",
                                address=hex(HIGH_ADDRESS + HIGH_OFFSET + 16 - LOAD_OFFSET))
    assert file_location["items"][0]["file_offset"] == hex(HIGH_OFFSET + 16), file_location
    snapshot = client.web_snapshot(danger_resolve_symbols_while_paused=True)["result"]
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

    validate_core_scripts(client, directory, core)

    info = client.tool("core_open", path=str(partial), executable=str(executable),
                       debug_symbols=str(debug))["result"]
    assert info["threads"] == 0 and info["symbol_match"] == "matched", info
    issues = [warning["message"] for warning in info["warnings"]
              if warning["code"] == "CORE_NOTE_UNAVAILABLE"]
    assert len(issues) == 2 and any("NT_PRSTATUS" in issue for issue in issues), info
    reply = client.tool("script_run", result_wait_ms=5000, src=f"""
        const main = await dbg.findSymbol("sparse_main");
        const external = await dbg.findSymbol("sparse_external");
        console.log(dbg.pid, main?.address === {ENTRY}n, external?.address === {ENTRY}n);
    """)
    assert reply["result"]["status"] == "completed", reply
    assert any(row["value"].get("values") == [17, True, True] for row in reply["output"]), reply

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
    decoded = client.script(f"""
        const [op] = dbg.disassemble({ENTRY}n, 1);
        console.log(op.byteSource, Array.from(op.bytes), op.references[0]?.address === {ENTRY + 4}n);
    """)
    assert probe_values(decoded) == [["executable", list(branch), True]], decoded

    code_core = directory / "code.core"
    nop = {"x86_64": b"\x90", "aarch64": bytes.fromhex("1f 20 03 d5")}[platform.machine()]
    instructions = nop * 1024
    with code_core.open("wb") as file:
        file.write(elf_header(4, 1)
                   + program(1, 5, 0x1000, BASE, len(instructions), len(instructions)))
        write_at(file, 0x1000, instructions)
    client.tool("core_open", path=str(code_core))
    decoded = client.script(f"""
        const rows = dbg.disassemble({BASE}n, 1024);
        console.log(rows.length, rows.every(row => row.mnemonic === "nop" && row.byteSource === "core"));
    """, result_wait_ms=5000)
    assert probe_values(decoded) == [[1024, True]], decoded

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
