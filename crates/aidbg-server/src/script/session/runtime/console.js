// @ts-check
import { jsState, maxFormatBytes, parse, host, stringify, valueStore } from "aidbg:runtime/index";
import { jsonText, preview } from "aidbg:runtime/bridge";

function boundedText(text) {
    const limit = maxFormatBytes;
    if (text.length <= limit / 3) return text;
    let bytes = 0, end = 0;
    for (const char of text) {
        const code = char.codePointAt(0);
        bytes += code < 128 ? 1 : code < 2048 ? 2 : code < 65536 ? 3 : 4;
        if (bytes > limit) {
            const line = text.lastIndexOf("\n", end - 1);
            return text.slice(0,line > 0 ? line : end) + "\n* Output truncated for display.";
        }
        end += char.length;
    }
    return text;
}

function consoleText(values) {
    // A standalone string is already formatted by the script.
    if (values.length === 1 && typeof values[0] === "string") return values[0];

    const active = new WeakSet();
    const chunks = [];
    let remaining = 16_384;
    let truncated = false;
    const write = text => {
        if (text.length > remaining) {
            chunks.push(text.slice(0, remaining).replace(/[\uD800-\uDBFF]$/, ""));
            truncated = true;
            remaining = 0;
        } else {
            chunks.push(text);
            remaining -= text.length;
        }
    };
    const format = (value, depth) => {
        const summary = preview(value);
        if (summary !== undefined) { format(summary, depth); return; }
        if (typeof value === "function") { write("<function>"); return; }
        if (valueStore(value)) { write(value.$format()); return; }
        if (typeof value === "string") {
            const excerpt = value.slice(0, 1024).replace(/[\uD800-\uDBFF]$/, "");
            write(depth === 0 ? excerpt : stringify(excerpt));
            if (excerpt.length < value.length) write(" <truncated string>");
            return;
        }
        if (typeof value === "bigint") { write(String(value) + "n"); return; }
        if (typeof value === "number" && Object.is(value, -0)) { write("-0"); return; }
        if (value === null || typeof value !== "object") { write(String(value)); return; }
        if (active.has(value)) { write("<circular>"); return; }
        if (depth >= 5) { write("<truncated at depth limit>"); return; }
        const indexed = Array.isArray(value) || ArrayBuffer.isView(value) && "length" in value && Number.isSafeInteger(value.length);
        const keys = indexed ? undefined : Object.keys(value);
        const count = keys?.length ?? value.length;
        const limit = Math.min(count, 32);
        active.add(value);
        write(indexed ? "[" : "{");
        for (let i = 0; i < limit && !truncated; i++) {
            if (i) write(", ");
            const key = keys ? keys[i] : String(i);
            if (!indexed) write((/^[a-zA-Z_$][\w$]*$/.test(key) ? key : stringify(key)) + ": ");
            const property = Object.getOwnPropertyDescriptor(value, key);
            if (property && !("value" in property)) write("<accessor>");
            else format(property?.value, depth + 1);
        }
        if (count > limit) write((limit ? ", " : "") + "<truncated: " + (count - limit) +
            (indexed ? " more elements>" : " more fields>"));
        write(indexed ? "]" : "}");
        active.delete(value);
    };
    for (let i = 0; i < values.length && !truncated; i++) {
        if (i) write(" ");
        try { format(values[i], 0); }
        catch (error) { write("<formatting failed: " + error + ">"); }
    }
    if (truncated) chunks.push("\n* Output truncated: console formatting limit reached.");
    return chunks.join("");
}

function makeConsole(id, generation) {
    const check = () => {
        if (generation !== jsState.targetGeneration() && !host.ownsReleasedOutput({id,generation})) throw new Error("debugger target changed");
    };
    return Object.freeze({
        log(...values) {
            check();
            const text = boundedText(consoleText(values));
            const raw = jsonText(values);
            const value = raw.length > 240000 ? {kind:"console",text,values:[text],truncated:true} : {kind:"console",text,values:parse(raw)};
            host.log(id,value);
        },

    });
}

export { boundedText, makeConsole };
