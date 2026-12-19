// @ts-check
import { batch } from "aidbg:runtime/expressions";
import { checkedWord, checkedAddress, dbg, instructionCount, integer, jsState, maxFormatBytes, memberOffset, memberType, host, selection, symbolLabel, typeInfo, unsignedBits, valueStore, word } from "aidbg:runtime/index";
import { boundedText } from "aidbg:runtime/console";
import { annotationAt, frame } from "aidbg:runtime/dbg";
import { dataProperty, preview, bytesFromHex, hexdump, jsonText, nativeDisassembly } from "aidbg:runtime/bridge";
import { readBytes } from "aidbg:runtime/memory";
import { dwarfType } from "aidbg:runtime/dwarf_types";
import { resolve } from "aidbg:runtime/types";

function sprintf(format, ...args) {
    let index = 0;
    return format.replace(/%([#0 +\-]*)(\d+)?(?:\.(\d+))?(?:hh|ll|[hljztL])?([%sdifeguxXopc])/g,
        (_, flags, width, precision, kind) => {
            if (kind === "%") return "%";
            if (index >= args.length) throw new TypeError("not enough printf arguments");
            let value = args[index++], text, prefix = "";
            const digits = precision === undefined ? undefined : Math.min(100, Number(precision));
            if (kind !== "s" && valueStore(value) && value.$read) value = value.$read();
            if (kind === "s") text = String(value).slice(0, digits ?? Infinity);
            else if (kind === "c") text = String.fromCodePoint(Number(value));
            else if ("feg".includes(kind)) {
                const number = Number(value);
                text = kind === "f" ? Math.abs(number).toFixed(digits ?? 6)
                    : kind === "e" ? Math.abs(number).toExponential(digits ?? 6)
                    : Math.abs(number).toPrecision(Math.max(1, digits ?? 6));
                prefix = number < 0 ? "-" : flags.includes("+") ? "+" : flags.includes(" ") ? " " : "";
            } else {
                let number = BigInt(value);
                if ("uxXop".includes(kind)) number = unsignedBits(64, number);
                const base = "xXp".includes(kind) ? 16 : kind === "o" ? 8 : 10;
                if (number < 0) { prefix = "-"; number = -number; }
                else if (flags.includes("+") && "di".includes(kind)) prefix = "+";
                else if (flags.includes(" ") && "di".includes(kind)) prefix = " ";
                if (kind === "p" || (flags.includes("#") && number !== 0n)) {
                    prefix += kind === "o" ? "0" : kind === "X" ? "0X" : base === 16 ? "0x" : "";
                }
                text = number === 0n && digits === 0 ? "" : number.toString(base).padStart(digits ?? 0, "0");
                if (kind === "X") text = text.toUpperCase();
            }
            const padding = Math.max(0, Math.min(65536, Number(width ?? 0)) - text.length - prefix.length);
            if (flags.includes("-")) return prefix + text + " ".repeat(padding);
            if (flags.includes("0") && digits === undefined && kind !== "s" && kind !== "c") return prefix + "0".repeat(padding) + text;
            return " ".repeat(padding) + prefix + text;
        });
}

function checkedFallback(mode) {
    if (mode !== "software" && mode !== "scratchpad")
        throw new Error("Expected next-fallback software|scratchpad.");
    return mode;
}

function makeFormat(id, generation) {
    const write = (kind,text) => {
        if (generation !== jsState.targetGeneration() && !host.ownsReleasedOutput({id,generation})) throw new Error("debugger target changed");
        host.log(id, {kind,text:boundedText(text)});
    };
    const print = (...items) => {
        const parts = [];
        let size = 0;
        for (const item of items) {
            if (size >= maxFormatBytes) {
                parts.push("\n* Output truncated for display.");
                break;
            }
            const text = display(item);
            parts.push(text);
            size += text.length + 1;
        }
        write("fmt",parts.join(" "));
    };
    const resolveAddress = at => typeof at === "string" ? host.address(at) : checkedWord(at);
    const checkTarget = () => {
        if (generation !== jsState.targetGeneration()) throw new Error("debugger target changed");
    };
    const currentTid = () => jsState.callbackTid ?? selection().tid ?? dbg.pid;
    const trace = tid => jsState.inspect.frames(tid, 25).map(frame);
    const frames = rows => rows.slice(0, 24).flatMap((row, i) => {
        const source = row.file ? " at " + row.file.split("/").pop() + ":" + row.line : "";
        const args = Object.entries(parametersOf(row)).map(([name, item]) => name + "=" + shownVariable(item)).join(", ");
        const inline = (row.inlineFrames ?? []).slice(0,8).map(item =>
            "    [inline] " + item.symbol + (item.callFile ? " at " + item.callFile.split("/").pop() + ":" + item.callLine : ""));
        return [...inline, "#" + i + " " + (row.demangledName ?? row.symbol ?? word(row.pc)) + "(" + args + ")" + source];
    }).concat(rows.length > 24 ? ["… more captured frames hidden for display"] : []);
    const shownVariable = item => item.value == null ? ({
        optimized_out:"<optimized out>", read_failed:"<unreadable>", missing_page:"<unreadable>",
    }[item.availability] ?? "<not available>") : display(item.value);
    const variables = (label, values) => Object.entries(values ?? {}).map(([name, item]) =>
        "  " + name + (item.type ? ": " + item.type : "") + " = " + shownVariable(item)
    ).reduce((lines, line) => (lines.push(line), lines), [label]);
    const parametersOf = row => ({...row.unavailableParameters, ...row.parameters});
    const localsOf = row => ({...row.unavailableLocals, ...row.locals});
    const currentFrame = () => {
        const row = trace(currentTid())[(jsState.callbackTid === undefined ? selection().index : 0)];
        if (!row) throw new RangeError("frame is unavailable");
        return row;
    };
    const snapshotText = async options => {
        const request = typeof options === "object" ? {...options} : {tid:options};
        const row = await dbg.snapshot(request);
        const lines = [row.incomplete?.length ? "Snapshot: partial" : "Snapshot",
            "Captured threads: " + row.threads.length + "/" + (row.threadCount ?? row.threads.length)];
        let size = 0, shown = 0;
        for (const thread of row.threads) {
            const group = ["Thread " + thread.tid, ...frames(thread.frames)];
            size += group.reduce((total,line) => total + line.length + 1,0);
            if (shown > 0 && size > 9 * 1024) break;
            lines.push(...group);
            shown++;
        }
        const hidden = row.threads.length - shown;
        if (hidden > 0) lines.push("* Display truncated: " + hidden + " captured threads hidden.");
        if (row.threadsOmitted) lines.push("* Thread capture limit omitted " + row.threadsOmitted + " threads.");
        for (const item of row.incomplete ?? []) {
            lines.push((item.tid ? "Thread " + item.tid + ": " : "") + item.stage + ": " + item.error);
        }
        print(lines.join("\n"));
    };
    const location = (address, row = dbg.symbolAt(address)) => {
        return word(address) + symbolLabel(row);
    };
    const fmt = {
        print,
        printf(format,...args) { write("fmt",sprintf(format,...args)); },
        sprintf, hexdump, bytesFromHex,
        pType(...items) { print(...items.map(item => (item?.$type ?? item).layout())); },
        status() { print(jsState.inspect.status()); },
        snapshot:snapshotText,
        async backtrace(tid = currentTid()) { await Promise.resolve(); checkTarget(); print(["Thread " + tid,...frames(trace(tid))].join("\n")); },
        backtraceAll:() => snapshotText({}),
        async locals() { await Promise.resolve(); checkTarget(); print(variables("Locals:",localsOf(currentFrame())).join("\n")); },
        async args() { await Promise.resolve(); checkTarget(); print(variables("Arguments:",parametersOf(currentFrame())).join("\n")); },
        async frame() {
            await Promise.resolve();
            checkTarget();
            const row = currentFrame();
            print(["Frame " + frames([row]).at(-1).replace(/^#0 /,"#" + (jsState.callbackTid === undefined ? selection().index : 0) + " "),
                ...variables("Arguments:",parametersOf(row)), ...variables("Locals:",localsOf(row))].join("\n"));
        },
        async registers() {
            await Promise.resolve();
            checkTarget();
            const raw = host.registers(currentTid(),false);
            const maps = dbg.mappings();
            print(Object.entries(raw).map(([name, value]) => {
                if (typeof value !== "bigint") return name + "  " + display(value);
                const map = maps.find(row => row.start <= value && value < row.end);
                return name.padEnd(5) + (map ? location(value) + (map.name?.startsWith("[") ? " " + map.name : "") :
                    word(value) + (value > 0n && value < 65536n ? " (" + value + ")" : ""));
            }).join("\n"));
        },
        async address(at) {
            const address = resolveAddress(at);
            const map = dbg.mappings().find(row => row.start <= address && address < row.end);
            const line = await dbg.addrToLine(address);
            const row = dbg.symbolAt(address);
            const typed = row?.kind === "data" && row.match !== "nearest"
                ? host.dataAt(checkedWord(address)) : null;
            const rule = annotationAt(address);
            const data = rule ? ["Annotation: " + jsonText(rule.location),
                "Type: " + rule.type.layout(), ...(typed ? ["DWARF type: " + typed.type] : []),
                "Value: " + rule.type.at(address).$format()] : typed ? describeDataAddress(row,typed) : [];
            print(["Address: " + location(address,row),
                ...(row?.match === "nearest" ? ["Nearest preceding symbol: " + row.name + "+" + word(row.offset)] : []),
                ...(row?.section ? ["Section: " + row.section] : []),
                ...(map ? ["Mapping: " + word(map.start) + "-" + word(map.end) + " " + map.prot + " " + (map.name || "anonymous")] : []),
                ...(line ? ["Source: " + line.file + ":" + line.line] : []), ...data].join("\n"));
        },
        memory(at, length) {
            const address = resolveAddress(at);
            const count = Math.min(integer(length, "invalid memory length"), 512);
            print([location(address), hexdump(readBytes(address,count), {showAscii:true}),
                ...(length > count ? ["… " + (length - count) + " more bytes"] : [])].join("\n"));
        },
        disassemble(at, count) {
            nativeDisassembly("print", id, generation, checkedAddress(at), instructionCount(count), undefined, "script");
        },
        modules() {
            const paths = new Map();
            for (const map of dbg.mappings()) {
                if (map.name?.startsWith("/") && !paths.has(map.name)) paths.set(map.name,map.start);
            }
            print([...paths].map(([path,address]) => word(address) + "  " + path).join("\n"));
        },
        async symbols(options = {}) {
            let {pattern = /.*/, limit, functionsOnly = false, dataOnly = false, all = false} =
                typeof options === "string" ? {pattern:options} : options;
            if (all) {
                if (typeof pattern !== "string" || !pattern) throw new TypeError("all requires a symbol name as pattern");
                limit = integer(limit ?? 4095, "invalid symbol limit");
                if (limit > 4095) throw new RangeError("symbol limit exceeds 4095");
                const matches = host.sameNameSymbols(pattern, 4096);
                const rows = matches.filter(row => (!functionsOnly || row.kind === "text") && (!dataOnly || row.kind === "data"));
                for (let offset = 0; offset < Math.min(limit, rows.length); offset += 16) {
                    print(rows.slice(offset, Math.min(offset + 16, limit)).map(row =>
                        word(row.address) + "  " + (row.demangledName ?? row.name) +
                        (row.module ? "  " + row.module : "")).join("\n"));
                }
                if (rows.length > limit || matches.length === 4096) print("… more symbols");
                else if (!rows.length) print("No loaded symbols match " + JSON.stringify(pattern));
                return;
            }
            limit ??= 32;
            if (typeof pattern === "string") pattern = new RegExp(pattern);
            integer(limit, "invalid symbol limit");
            if (limit > 128) throw new RangeError("symbol limit exceeds 128");
            const rows = [];
            for await (const row of dbg.iterSymbols(pattern)) {
                if (functionsOnly && row.kind !== "text" || dataOnly && row.kind !== "data") continue;
                if (rows.length === limit) { rows.push("… more symbols"); break; }
                rows.push(word(row.address) + "  " + (row.demangledName ?? row.name));
            }
            print(rows.join("\n"));
        },
        diff(before, after) { print(diffData(before,after).join("\n") || "No changes"); },
        gdb(command,vars) { return batch({command,id,generation},vars); },
    };
    return Object.freeze(fmt);
}

function describeDataAddress(symbol, typed) {
    const type = dwarfType(typed);
    const lines = typed.type ? ["Type: " + typed.type] : [];
    let value = type.at(symbol.address);
    if (symbol.offset === 0n) return value ? [...lines,"Value: " + value.$format()] : lines;
    let offset = Number(symbol.offset);
    if (!Number.isSafeInteger(offset)) return lines;
    const path = [];
    for (let depth = 0; depth < 8; depth++) {
        const info = typeInfo(value.$type);
        if (info.kind !== "struct") break;
        const matches = Object.entries(info.fields).filter(([, index]) => {
            const start = info.members[index + memberOffset];
            const member = typeInfo(resolve(info.members[index + memberType],value.$type));
            return member.kind !== "bitfield" && member.size !== undefined
                && start <= offset && offset - start < member.size;
        });
        if (matches.length !== 1) break;
        const [name,index] = matches[0];
        offset -= info.members[index + memberOffset];
        value = value[name];
        path.push(name);
        if (offset === 0) return [...lines,"Member: " + path.join("."),"Value: " + value.$format()];
    }
    return lines;
}

function display(value) {
    const active = new WeakSet();
    const format = (item,depth) => {
        const summary = preview(item);
        if (summary !== undefined) return format(summary, depth);
        if (typeof item === "function") return "<function>";
        if (valueStore(item)) return item.$format();
        if (typeof item === "string") {
            return depth === 0 ? item : JSON.stringify(item.slice(0,256)) + (item.length > 256 ? " …" : "");
        }
        if (item === undefined) return "<not available>";
        if (typeof item === "bigint") return item.toString() + "n";
        if (item === null || typeof item !== "object") return String(item);
        if (active.has(item)) return "<cycle>";
        if (depth >= 4) return "…";
        active.add(item);
        const indexed = Array.isArray(item) || ArrayBuffer.isView(item) && "length" in item && Number.isSafeInteger(item.length);
        const keys = indexed ? undefined : Object.keys(item);
        const length = keys?.length ?? item.length;
        const rows = [];
        for (let i = 0; i < Math.min(32,length); i++) {
            rows.push(keys === undefined ? format(dataProperty(item,i),depth+1) : keys[i] + ": " + format(dataProperty(item,keys[i]),depth+1));
        }
        if (length > 32) rows.push("… " + (length - 32) + " more " + (indexed ? "items" : "fields"));
        active.delete(item);
        return (indexed ? "[" : "{") + rows.join(", ") + (indexed ? "]" : "}");
    };
    return format(value,0);
}

function diffData(before, after) {
    const visited = new WeakMap(), lines = [];
    let budget = 10000;
    const walk = (left, right, path, depth) => {
        --budget;
        if (Object.is(left,right)) return;
        left = preview(left) ?? left;
        right = preview(right) ?? right;
        if (depth < 32 && left && right && typeof left === "object" && typeof right === "object" &&
            Array.isArray(left) === Array.isArray(right)) {
            let matches = visited.get(left);
            if (!matches) visited.set(left, matches = new WeakSet());
            if (matches.has(right)) return;
            matches.add(right);
            for (const key of new Set([...Object.keys(left), ...Object.keys(right)])) {
                if (budget <= 0 || lines.length >= 128) break;
                const child = /^\d+$/.test(key) && Array.isArray(left) ? path + "[" + key + "]" :
                    (path ? path + "." : "") + key;
                walk(dataProperty(left,key,missing),
                    dataProperty(right,key,missing),child,depth+1);
            }
            if (Array.isArray(left) && left.length !== right.length) {
                walk(left.length,right.length,path + ".length",depth+1);
            }
            return;
        }
        const render = value => value === missing ? "<absent>" :
            typeof value === "string" ? JSON.stringify(value.slice(0,256)) + (value.length > 256 ? " …" : "") : display(value);
        lines.push((path || "<root>") + ": " + render(left) + " -> " + render(right));
    };
    const missing = Symbol();
    walk(before,after,"",0);
    if (budget <= 0 || lines.length >= 128) lines.push("… diff limit reached");
    return lines;
}

export { checkedFallback, makeFormat };
