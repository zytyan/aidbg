// @ts-check
/** @import { InstructionXrefOptions, InstructionXrefResult, MemoryView, PointerXrefOptions, PointerXrefResult } from "aidbg:contract" */
import { action, checkedWord, apply, arrayBufferLength, dbg, integer, jsState, host, typedArrayBuffer } from "aidbg:runtime/index";
import { presentationRead } from "aidbg:runtime/value_format";
import { fromUtf8, utf8 } from "aidbg:runtime/bridge";

function readBytes(address, length) {
    length = integer(length, "invalid read length");
    if (jsState.activeFormat) return presentationRead(host.read, address, length);
    return jsState.nativeReadBytes(checkedWord(address), length);
}

function readBytesInto(output, address, length = output.length) {
    if (!(output instanceof Uint8Array)) throw new TypeError("expected Uint8Array");
    apply(arrayBufferLength, apply(typedArrayBuffer, output, []), []);
    return jsState.nativeReadInto(output, checkedWord(address), integer(length, "invalid read length"));
}

function writeBytes(address, bytes) {
    if (!(bytes instanceof Uint8Array)) throw new TypeError("expected Uint8Array");
    apply(arrayBufferLength,apply(typedArrayBuffer,bytes,[]),[]);
    jsState.write(checkedWord(address),bytes);
    action("write", undefined, undefined, bytes.length+" B at 0x"+address.toString(16));
}

function create_memory() {
    return {
        readBytes, readBytesInto, writeBytes,
        readCString(address, maxLen = 4096) {
            const length = integer(maxLen, "invalid string length");
            const bytes = host.readPrefix({address:checkedWord(address), length});
            let end = bytes.indexOf(0);
            if (end === -1) {
                if (bytes.length < length) throw new Error("C string crosses unavailable memory");
                end = bytes.length;
            }
            return fromUtf8(bytes.slice(0, end));
        },
        readAsType(address, type) { return type.at(address); },
        /** @overload
         * @param {bigint} address
         * @param {PointerXrefOptions} [options]
         * @returns {PointerXrefResult}
         */
        /** @overload
         * @param {bigint} address
         * @param {InstructionXrefOptions} options
         * @returns {InstructionXrefResult}
         */
        /** @overload
         * @param {bigint} address
         * @param {Parameters<MemoryView["xref"]>[1]} options
         * @returns {ReturnType<MemoryView["xref"]>}
         */
        xref(address, options = {}) {
            const {start, end, instructionReferences, limit, maxScanBytes, alignment, resumeFrom} = options;
            const row = host.xref({address:checkedWord(address), instructionReferences, limit, maxScanBytes, alignment,
                start:start === undefined ? undefined : checkedWord(start), end:end === undefined ? undefined : checkedWord(end),
                resumeFrom:resumeFrom === undefined ? undefined : checkedWord(resumeFrom)});
            const result = {kind:row.kind, scannedBytes:row.scanned_bytes,
                nextAddress:row.next_address ?? null, warnings:row.warnings};
            if (row.kind === "pointer_value") {
                return {...result, matches:row.matches, uncapturedBytes:row.uncaptured_bytes};
            }
            return {...result, matches:row.matches.map(match => ({instruction:match.instruction,
                kind:match.kind, mnemonic:match.mnemonic, function:match.function ?? null,
                sourceLine:match.source_line ?? null}))};
        },
        search(pattern, startRange, endRange) {
            const needle = typeof pattern === "string" ? utf8(pattern) : pattern;
            if (!(needle instanceof Uint8Array) || !needle.length || needle.length > 65536) throw new TypeError("invalid search pattern");
            checkedWord(startRange); checkedWord(endRange);
            if (endRange < startRange) throw new RangeError("invalid search range");
            const native = jsState.coreSearch(needle, checkedWord(startRange), checkedWord(endRange));
            if (native != null) return native;
            const matches = [], chunk = 65536n;
            const mappings = dbg.mappings().filter(m => m.prot.startsWith("r"));
            for (const map of mappings) {
                let start = startRange > map.start ? startRange : map.start;
                const end = endRange < map.end ? endRange : map.end;
                while (start < end && start + BigInt(needle.length) <= endRange) {
                    const stop = start + chunk < end ? start + chunk : end;
                    const extended = stop + BigInt(needle.length - 1);
                    const limit = extended < endRange ? extended : endRange;
                    const bytes = host.readPrefix({address:checkedWord(start), length:Number(limit - start)});
                    for (let i = 0; i + needle.length <= bytes.length && BigInt(i) < stop - start; i++) {
                        if (needle.every((byte, offset) => byte === bytes[i + offset])) {
                            if (matches.length === 65536) throw new RangeError("memory search produced too many matches");
                            matches.push(start + BigInt(i));
                        }
                    }
                    start = stop;
                }
            }
            return matches;
        },
    };
}

export { create_memory, readBytes, writeBytes };
