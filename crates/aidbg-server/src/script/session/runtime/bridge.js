// @ts-check
import { host, hostErrors, integer, jsState, maxInstructions, stringify, valueKeys, valueStore, word } from "aidbg:runtime/index";
import { summarize, valueJsonBudget } from "aidbg:runtime/value";

function create_instructionCount() {
    return count => {
        if (count === undefined) return undefined;
        count = integer(count, "invalid instruction count");
        if (count < 1 || count > maxInstructions) {
            throw new RangeError("instruction count must be in 1..=" + maxInstructions);
        }
        return count;
    };
}

function nativeDisassembly(method, ...args) {
    try { return jsState.disassembly[method](...args); }
    catch (error) {
        if (error instanceof Error) hostErrors.add(error);
        throw error;
    }
}

/** @returns {(row: import("aidbg:contract").AddressSymbol | null | undefined) => string} */
function create_symbolLabel() {
    return row => {
        if (!row || row.match === "nearest") return "";
        const name = row.match === "module" ? row.module.path.split("/").pop() : row.demangledName ?? row.name;
        return " <" + name + (row.offset ? "+" + word(row.offset) : "") + ">";
    };
}

function utf8(text) {
    const bytes = [];
    for (const char of text) {
        let n = char.codePointAt(0);
        if (n < 0x80) bytes.push(n);
        else if (n < 0x800) bytes.push(0xc0 | n >> 6, 0x80 | n & 63);
        else if (n < 0x10000) {
            if (n >= 0xd800 && n <= 0xdfff) n = 0xfffd;
            bytes.push(0xe0 | n >> 12, 0x80 | n >> 6 & 63, 0x80 | n & 63);
        } else bytes.push(0xf0 | n >> 18, 0x80 | n >> 12 & 63, 0x80 | n >> 6 & 63, 0x80 | n & 63);
    }
    return Uint8Array.from(bytes);
}

function fromUtf8(bytes) {
    let text = "";
    for (let i = 0; i < bytes.length;) {
        const initial = bytes[i++];
        if (initial < 0x80) { text += String.fromCharCode(initial); continue; }
        const count = initial >= 0xc2 && initial <= 0xdf ? 1
            : initial >= 0xe0 && initial <= 0xef ? 2 : initial >= 0xf0 && initial <= 0xf4 ? 3 : 0;
        let code = initial & (0x7f >> (count + 1));
        let valid = count !== 0;
        for (let j = 0; j < count; j++) {
            const b = bytes[i];
            if (!(b >= 0x80 && b <= 0xbf)
                || (j === 0 && ((initial === 0xe0 && b < 0xa0) || (initial === 0xed && b >= 0xa0)
                    || (initial === 0xf0 && b < 0x90) || (initial === 0xf4 && b >= 0x90)))) {
                valid = false;
                break;
            }
            i++;
            code = code << 6 | b & 63;
        }
        text += valid ? String.fromCodePoint(code) : "\ufffd";
    }
    return text;
}

function bytesFromHex(text) {
    const hex = text.trim().replace(/0x/gi, "").replace(/[\s:_-]/g, "");
    if (hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) throw new TypeError("invalid hexadecimal bytes");
    const data = new Uint8Array(hex.length / 2);
    for (let i = 0; i < data.length; i++) data[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return data;
}

function hexdump(data, options = {}) {
    if (!(data instanceof Uint8Array)) throw new TypeError("expected Uint8Array");
    const group = integer(options.groupSize ?? 1, "invalid group size") || data.length || 1;
    const groups = integer(options.groupsPerLine ?? 16, "invalid groups per line") || Math.ceil(data.length / group) || 1;
    const sep = options.separator ?? " ";
    const lines = [];
    for (let i = 0; i < data.length; i += groups * group) {
        const chunks = [], line = data.subarray(i, i + groups * group);
        for (let j = 0; j < line.length; j += group) {
            const bytes = Array.from(line.subarray(j, j + group));
            if (options.endian === "le" || options.endian === "host") bytes.reverse();
            chunks.push((options.prefix ? "0x" : "") + bytes.map(b => b.toString(16).padStart(2, "0")).join(""));
        }
        let out = chunks.join(sep);
        if (options.showAscii) out += "  |" + Array.from(line, b => b >= 32 && b <= 126 ? String.fromCharCode(b) : ".").join("") + "|";
        lines.push(out);
    }
    return lines.join("\n");
}

// Only register inert snapshots here. No status lookup, live getters or
// callback ownership checks when a handle outlives the stop that created it.
const handles = new WeakMap();
// Reuse the preview index for inert TIDs. Probing native classes here would
// cross the JS/Rust boundary for every object in both console snapshots.
export const describeThread = handles.set.bind(handles);
const threadLists = new WeakMap();
export const describeThreadList = threadLists.set.bind(threadLists);
export const threadList = threadLists.get.bind(threadLists);
export function describeHandle(handle, data) {
    const description = Object.freeze(data);
    handles.set(handle, description);
    Object.defineProperty(handle, "toJSON", {value:() => description});
    return handle;
}

export function preview(value) {
    const handle = handles.get(value);
    if (typeof handle === "number") return {tid:handle};
    if (handle) return handle;
    const tids = threadList(value)?.tids;
    if (tids) return tids.map(tid => ({tid}));
    const store = valueStore(value);
    const address = store?.[valueKeys.address];
    if (address !== undefined) return "Value at " + word(address);
    if (!store && value !== null && typeof value === "object" && host.isProxy(value)) return "<proxy>";
}

/** @param {unknown} [missing] */
export function dataProperty(object, key, missing = undefined) {
    const d = Object.getOwnPropertyDescriptor(object, key);
    return !d ? missing : "value" in d ? d.value : "<accessor>";
}

function jsonText(value) {
    // JSON.stringify invokes toJSON and getters before a replacer gets control.
    // Build a data-only tree first, including for the structured console output.
    const active = new WeakSet();
    let chargeValue;
    let remaining = 1_048_576;
    const copy = value => {
        if (--remaining < 0) throw new RangeError("JSON serialization node limit reached");
        if (typeof value === "bigint") return value.toString();
        if (typeof value === "function") return "<function>";
        if (value === null || typeof value !== "object") return value;
        const summary = preview(value);
        if (summary !== undefined) return summary;
        if (value instanceof Uint8Array) return Array.from(value);
        if (valueStore(value)) return summarize(value, chargeValue ??= valueJsonBudget());
        if (active.has(value)) return "[Circular]";
        active.add(value);
        const out = Array.isArray(value) ? [] : Object.create(null);
        if (Array.isArray(value)) {
            for (let i = 0; i < value.length; i++) out.push(copy(dataProperty(value, i)));
        } else {
            for (const key of Object.keys(value)) out[key] = copy(dataProperty(value, key));
        }
        active.delete(value);
        return out;
    };
    return stringify(copy(value)) ?? "null";
}

export { bytesFromHex, create_instructionCount, create_symbolLabel, fromUtf8, hexdump, jsonText, nativeDisassembly, utf8 };
