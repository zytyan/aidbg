import { waitCall, action, checkedWord } from "aidbg:runtime/index";
import { bound, dynamicLength, encodeValue, resolve, scalarBytes, terminatedBytes } from "aidbg:runtime/types";
import { UnreadableValue, activePrinters, addr, arrayIndex, derefPointer, integer, isIndexed, jsState, maxAddress, memberOffset, memberType, missingValueProperty, host, scalarSpec, summarizeValue, typeInfo, uncheckedIndex, unsignedBits, valueHandler, valueKeys, valueStore, valueTargets, values, view, word } from "aidbg:runtime/index";
import { readBytes, writeBytes } from "aidbg:runtime/memory";
import { fromUtf8, utf8 } from "aidbg:runtime/bridge";
import { formatRecords, formatValue, presentValue } from "aidbg:runtime/value_format";

function valueSize(info, store) {
    if (info.kind === "array") {
        const length = dynamicLength(info,store);
        return length === undefined ? undefined : integer(length * info.element.$size,"array byte size exceeds safe integer range");
    }
    if (info.tail !== undefined) {
        const tail = store[valueKeys.value][info.tail].$size;
        return tail === undefined ? info.size : Math.max(info.size, info.members[info.fields[info.tail] + memberOffset] + tail);
    }
    return info.size;
}

function getValueBytes(store) {
    const info = store[valueKeys.info];
    bound(store);
    const bytes = store[valueKeys.bytes];
    if (bytes !== undefined) return bytes;
    const size = valueSize(info,store);
    if (size === undefined) throw new TypeError("value has no known byte size");
    return readBytes(store[valueKeys.address],size);
}

function setValueBytes(store, bytes) {
    const info = store[valueKeys.info];
    bound(store);
    if (!(bytes instanceof Uint8Array)) throw new TypeError("expected Uint8Array");
    if (bytes.length !== valueSize(info,store)) throw new RangeError("byte length differs from C storage size");
    if (store[valueKeys.inline]) {
        store[valueKeys.bytes] = bytes;
        return;
    }
    writeBytes(store[valueKeys.address],bytes);
}

function readScalar(store) {
    const info = store[valueKeys.info];
    return view(getValueBytes(store))["get" + scalarSpec[info.scalar][0]](0,info.littleEndian ?? true);
}

function writeScalar(store, value) {
    setValueBytes(store,encodeValue(store[valueKeys.info],value));
}

function readBitWord(store, bytes) {
    bound(store);
    const data = store[valueKeys.snapshot] ? getValueBytes(store) : readBytes(store[valueKeys.address],bytes);
    return data.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);
}

function readBitfield(store) {
    const {scalar, bit:[shift,width]} = store[valueKeys.info];
    const mask = (1n << BigInt(width)) - 1n;
    const raw = (readBitWord(store,Math.ceil((shift + width) / 8)) >> BigInt(shift)) & mask;
    const n = scalar.startsWith("i") ? BigInt.asIntN(width,raw) : raw;
    return scalarSpec[scalar][1] === 8 ? n : Number(n);
}

function writeBitfield(store, value) {
    const {scalar, bit:[shift,width]} = store[valueKeys.info];
    scalarBytes(scalar,value);
    const n = BigInt(value);
    if (n !== (scalar.startsWith("i") ? BigInt.asIntN(width,n) : unsignedBits(width, n))) {
        throw new RangeError("integer does not fit the bitfield");
    }
    const bytes = Math.ceil((shift + width) / 8);
    const mask = (1n << BigInt(width)) - 1n;
    let raw = (readBitWord(store,bytes) & ~(mask << BigInt(shift))) | ((n & mask) << BigInt(shift));
    const data = new Uint8Array(bytes);
    for (let i = 0; i < bytes; i++, raw >>= 8n) data[i] = Number(raw & 255n);
    writeBytes(store[valueKeys.address],data);
}

function valueAddress(store) {
    bound(store);
    const address = store[valueKeys.address];
    if (address === undefined) throw new TypeError("value is not bound to target memory");
    return address;
}

function valueOffset(base, offset) {
    if (jsState.activeFormat && base + BigInt(offset) > maxAddress) {
        throw new UnreadableValue(base, "address range overflow");
    }
    return addr(base,offset);
}

// Keep the backing buffer private. Only pointer dereferences switch back to target memory.
function localValue(type, bytes, tid) {
    return makeValue(type, {[valueKeys.snapshot]:true, [valueKeys.bytes]:bytes,
        [valueKeys.tid]:tid, [valueKeys.root]:jsState.addressGeneration()});
}

function snapshotChild(store, type, offset, self) {
    const data = store[valueKeys.bytes], info = typeInfo(resolve(type,self));
    const size = info.kind === "bitfield" ? Math.ceil((info.bit[0] + info.bit[1]) / 8) : info.size;
    if (size === undefined || offset < 0 || offset + size > data.length) throw new RangeError("outside localVar snapshot");
    return makeValue(type, {[valueKeys.snapshot]:true, [valueKeys.bytes]:data.subarray(offset,offset+size),
        [valueKeys.parent]:store[valueKeys.value], [valueKeys.inheritTid]:true,
        [valueKeys.self]:self, [valueKeys.root]:store[valueKeys.root]});
}

function valueField(store, name) {
    const info = store[valueKeys.info];
    bound(store);
    const field = info.fields[name];
    const type = info.members[field + memberType], offset = info.members[field + memberOffset];
    if (store[valueKeys.snapshot]) return snapshotChild(store,type,offset,store[valueKeys.type]);
    return makeValue(type,{[valueKeys.address]:valueOffset(store[valueKeys.address],offset), [valueKeys.parent]:store[valueKeys.value],
        [valueKeys.inheritTid]:true, [valueKeys.self]:store[valueKeys.type], [valueKeys.root]:store[valueKeys.root]});
}

function valueAtIndex(store, index, checked) {
    const info = store[valueKeys.info];
    bound(store);
    index = integer(index,"array index must be a nonnegative safe integer");
    const count = checked ? dynamicLength(info,store) : undefined;
    if (count !== undefined && index >= count) throw new RangeError("index exceeds the length");
    const element = resolve(info.element,store[valueKeys.self]);
    if (checked && info.kind === "array" && count === undefined) throw new TypeError("use $atUnchecked for an unsized array");
    const base = info.kind === "ptr" ? readScalar(store) : store[valueKeys.address];
    if (info.kind === "ptr" && base === 0n) throw new RangeError("null pointer");
    return elementAt(store,element,base,index);
}

function elementAt(store, element, base, index) {
    const size = element.$size;
    if (size === undefined && index !== 0) throw new TypeError("element size is unknown");
    if (store[valueKeys.snapshot] && store[valueKeys.info].kind === "array")
        return snapshotChild(store,element,index * size,store[valueKeys.self]);
    return makeValue(element,{[valueKeys.address]:valueOffset(base,BigInt(index) * BigInt(size ?? 0)), [valueKeys.parent]:store[valueKeys.value],
        [valueKeys.inheritTid]:true, [valueKeys.self]:store[valueKeys.self], [valueKeys.root]:store[valueKeys.root] ?? jsState.addressGeneration()});
}

function derefTerminated(store) {
    const info = store[valueKeys.info], element = store[valueKeys.terminatedElement];
    const bytes = terminatedBytes(readScalar(store),element,info.terminated);
    if (element.char) return fromUtf8(bytes);
    const data = view(bytes);
    return Array.from({length:bytes.length / element.size}, (_, index) => {
        const item = data["get" + scalarSpec[element.scalar][0]](index * element.size,element.littleEndian ?? true);
        return element.terminated === undefined ? item : valueAtIndex(store,index,false).$deref();
    });
}

function writeTerminated(store, contents) {
    const info = store[valueKeys.info], element = store[valueKeys.terminatedElement];
    const base = readScalar(store);
    const previous = terminatedBytes(base,element,info.terminated);
    const length = element.char ? (typeof contents === "string" ? utf8(contents) : undefined) : contents;
    if (element.char ? !length : !Array.isArray(length)) throw new TypeError("invalid terminated sequence contents");
    const count = length.length;
    const bytes = new Uint8Array(integer((count + 1) * element.size,"terminated sequence is too large"));
    for (let index = 0; index < count; index++) {
        const encoded = element.char ? [length[index]] : encodeValue(element,length[index]);
        if (encoded.every(byte => byte === 0)) throw new TypeError("sequence content contains a terminator");
        bytes.set(encoded,index * element.size);
    }
    writeBytes(base,bytes);
    const previousBytes = previous.length + element.size;
    return bytes.length > previousBytes ?
        {writtenBytes:bytes.length, previousBytes, warning:"write exceeded the previous sequence extent"} :
        {writtenBytes:bytes.length, previousBytes};
}

function valueFormatOptions(options) {
    if (options !== undefined && (options === null || typeof options !== "object")) {
        throw new TypeError("expected Value format options");
    }
    const defaults = {indent:2, maxDepth:4, maxElements:32, maxFields:32, maxStringLength:256, maxNodes:200, deref:2};
    const enums = options?.enums === undefined ? "name" : options.enums;
    if (enums !== "name" && enums !== "raw") throw new TypeError("invalid enums format option");
    const wchar = options?.wchar ?? "number";
    if (!["number","character"].includes(wchar)) throw new TypeError("invalid wchar format option");
    return {...Object.fromEntries(Object.entries(defaults).map(([key, fallback]) => {
        const option = options?.[key];
        const n = integer(option === undefined || (key === "deref" && option === true) ? fallback : option, "invalid " + key);
        const max = ["maxElements", "maxFields", "maxStringLength", "maxNodes"].includes(key) ? 4096 : 32;
        if (n > max) throw new RangeError(key + " exceeds the format limit");
        return [key,n];
    })), enums, wchar};
}

function readOnlySnapshot() {
    throw new TypeError("localVar snapshot is read-only");
}

function getValueProperty(store,key) {
    if (store[valueKeys.snapshot] && (key === "$write" || key === "$writeBytes" || key === "$writeContents"))
        return readOnlySnapshot;
    const info = store[valueKeys.info];
    const {kind} = info;
    switch (key) {
    case "$type": return store[valueKeys.type];
    case "$asType": return type => type.at(valueAddress(store),store[valueKeys.value].$tid);
    case "$toJS": return options => presentValue(store,options);
    case "$format": return options => formatValue(store,options);
    case Symbol.toPrimitive: return hint => {
        if (hint !== "string" && hint !== "default") {
            throw new TypeError("Value requires an explicit numeric read");
        }
        return formatValue(store);
    };
    case "$size": return valueSize(info,store);
    case "$parent": return store[valueKeys.parent];
    case "$tid": return store[valueKeys.tid] ?? (store[valueKeys.inheritTid] ? store[valueKeys.parent]?.$tid : undefined);
    case "$toJson":
    case "$dumpString": return summarizeValue.bind(undefined,store);
    case "$address":
        if (kind !== "bitfield") return valueAddress.bind(undefined,store);
        break;
    case "$readBytes":
        if (kind !== "fn" && kind !== "bitfield") {
            if (store[valueKeys.snapshot]) return () => getValueBytes(store).slice();
            return store[valueKeys.readBytesMethod] ??= getValueBytes.bind(undefined,store);
        }
        break;
    case "$writeBytes":
        if (kind !== "fn" && kind !== "bitfield") {
            return store[valueKeys.writeBytesMethod] ??= setValueBytes.bind(undefined,store);
        }
        break;
    case "$read":
        if (kind === "bitfield") return readBitfield.bind(undefined,store);
        if (kind === "scalar" || kind === "ptr") {
            return store[valueKeys.readMethod] ??= readScalar.bind(undefined,store);
        }
        break;
    case "$write":
        if (kind === "bitfield") return writeBitfield.bind(undefined,store);
        if (kind === "scalar" || kind === "ptr") return writeScalar.bind(undefined,store);
        break;
    case "$length":
        if (isIndexed(kind)) return dynamicLength(info,store);
        break;
    case "$atUnchecked":
        if (isIndexed(kind)) return uncheckedIndex.bind(undefined,store);
        break;
    case "$deref":
        if (kind === "ptr") {
            return (store[valueKeys.terminatedElement] ? derefTerminated : derefPointer).bind(undefined,store);
        }
        break;
    case "$writeContents":
        if (store[valueKeys.terminatedElement]) return writeTerminated.bind(undefined,store);
        break;
    }
    if (info.fields && Object.hasOwn(info.fields,key)) return valueField(store,key);
    if (isIndexed(kind) && arrayIndex(key)) return valueAtIndex(store,Number(key),true);
    return missingValueProperty;
}

function setValueProperty(store,key,value) {
    if (store[valueKeys.snapshot]) readOnlySnapshot();
    const info = store[valueKeys.info];
    if (key === "$tid") {
        if (value !== undefined && (!Number.isSafeInteger(value) || value <= 0)) throw new RangeError("invalid TID");
        store[valueKeys.tid] = value;
        store[valueKeys.inheritTid] = false;
        return true;
    }
    if (info.fields && Object.hasOwn(info.fields,key)) { assign(valueField(store,key),value); return true; }
    if (isIndexed(info.kind) && arrayIndex(key)) { assign(valueAtIndex(store,Number(key),true),value); return true; }
    throw new TypeError("value property is read-only");
}

function create_valueHandler() {
    return {
        get(object,key) {
            const value = getValueProperty(valueTargets.get(object),key);
            return value === missingValueProperty ? Reflect.get(object,key) : value;
        },
        set(object,key,value) {
            return setValueProperty(valueTargets.get(object),key,value);
        },
    };
}

function create_nativeValueHooks() {
    return {
        toPrimitive:Symbol.toPrimitive,
        get(store,key) {
            const value = getValueProperty(store,key);
            if (value !== missingValueProperty) return value;
            const prototype = Object.getPrototypeOf(store[valueKeys.value]);
            return prototype === null ? undefined : Reflect.get(prototype,key,store[valueKeys.value]);
        },
        set: setValueProperty,
    };
}

function makeValue(original, store) {
    const type = resolve(original,store[valueKeys.self]);
    const info = typeInfo(type);
    if (info.kind === "void") return undefined;
    const terminatedElement = info.kind === "ptr" && info.terminated !== undefined
        ? typeInfo(resolve(info.element)) : undefined;
    if (info.kind !== "fn" && !store[valueKeys.snapshot]) {
        return jsState.createCompactValue(store,type,info,terminatedElement,jsState.compactValueKeys);
    }
    if (terminatedElement !== undefined) store[valueKeys.terminatedElement] = terminatedElement;
    store[valueKeys.type] = type;
    store[valueKeys.info] = info;
    const object = store[valueKeys.snapshot] ? Object.freeze(Object.create(null)) : (...args) => invoke(info,store,args);
    const proxy = new Proxy(object,valueHandler);
    store[valueKeys.value] = proxy;
    valueTargets.set(object,store);
    values.set(proxy,store);
    return proxy;
}

function assign(target, source) {
    const dest = valueStore(target), src = valueStore(source);
    if (!dest || (!target.$writeBytes && !target.$write)) throw new TypeError("value is not assignable");
    if (!src) {
        if (!target.$write) throw new TypeError("assign a C Value of the same type");
        target.$write(source);
        return;
    }
    const expected = typeInfo(dest[valueKeys.type]), actual = typeInfo(src[valueKeys.type]);
    if (dest[valueKeys.type] !== src[valueKeys.type] && (expected.kind !== actual.kind || expected.kind !== "scalar" || expected.scalar !== actual.scalar)) {
        throw new TypeError("incompatible C types");
    }
    if (expected.kind === "scalar" && expected.littleEndian !== actual.littleEndian) target.$write(source.$read());
    else if (target.$writeBytes && source.$readBytes) target.$writeBytes(source.$readBytes());
    else if (target.$write && source.$read) target.$write(source.$read());
    else throw new TypeError("value storage is not assignable");
}

function valueJsonBudget() {
    let remaining = 16_384;
    return () => {
        if (remaining-- === 0) throw new RangeError("Value JSON serialization node limit reached");
    };
}

function summarize(value, charge, depth = 0, sample) {
    charge();
    const store = valueStore(value);
    const type = store[valueKeys.type];
    const info = typeInfo(type);
    const printer = jsState.prettyPrinters.get(type);
    if (printer && !activePrinters.has(type)) {
        activePrinters.add(type);
        try {
            const formatted = printer(value);
            if (formatted !== undefined) {
                if (typeof formatted !== "string") throw new TypeError("expected a pretty-printer string");
                return formatted;
            }
        } finally {
            activePrinters.delete(type);
        }
    }
    if (value.$read) {
        const result = sample === undefined ? value.$read() :
            sample.data["get" + scalarSpec[info.scalar][0]](sample.offset,info.littleEndian ?? true);
        return typeof result === "bigint" ? (info.kind === "ptr" ? word(result) : result.toString()) : result;
    }
    if (depth >= 16) return "[Depth limit]";
    if (info.fields) {
        bound(store);
        const names = Object.keys(info.fields);
        const row = sample ?? formatRecords(type,store[valueKeys.address],names,1)?.(0);
        return Object.fromEntries(names.map(name => [name,summarize(value[name],charge,depth+1,row?.get(name))]));
    }
    if (info.kind === "array") {
        const length = value.$length;
        if (length !== undefined) {
            bound(store);
            const count = Math.min(length,1024);
            const fields = typeInfo(info.element).fields;
            const rows = fields && depth < 15 ? formatRecords(info.element,store[valueKeys.address],
                Object.keys(fields),count) : undefined;
            return Array.from({length:count}, (_,i) => summarize(value[i],charge,depth+1,rows?.(i)));
        }
    }
    if (info.kind === "fn") return word(value.$address());
    return "[Unsized array]";
}

function invoke(info, store, args) {
    const tid = store[valueKeys.value].$tid;
    if (tid === undefined) throw new TypeError("bind a thread before calling a C function");
    bound(store);
    if (args.length < info.args.length || (!info.variadic && args.length !== info.args.length)) throw new TypeError("incorrect C argument count");
    const encoded = args.map((value,i) => {
        const inferred = valueStore(value);
        const type = info.args[i] ?? inferred?.[valueKeys.type];
        if (!type) throw new TypeError("variadic arguments must be typed C Values");
        const arg = typeInfo(resolve(type));
        if (!arg.scalar) throw new TypeError("unsupported C argument type");
        if (inferred) {
            if (typeInfo(inferred[valueKeys.type]).scalar !== arg.scalar) throw new TypeError("incompatible C argument");
            value = value.$read();
        }
        return {kind:arg.scalar, bytes:scalarBytes(arg.scalar,value)};
    });
    const ret = typeInfo(resolve(info.returns));
    const stack = new Error().stack;
    return Promise.resolve().then(async () => {
        store.validateThread?.();
        host.call({tid,address:checkedWord(store[valueKeys.address]),args:encoded,returns:ret.scalar ?? ret.kind,fixed:info.args.length,variadic:info.variadic});
        const bytes = await waitCall();
        action("call",tid,undefined,undefined,stack);
        return ret.kind === "void" ? undefined : makeValue(info.returns, {[valueKeys.bytes]:bytes});
    });
}

export { localValue, create_nativeValueHooks, create_valueHandler, elementAt, makeValue, readBitfield, readScalar, summarize, valueAddress, valueAtIndex, valueFormatOptions, valueJsonBudget, valueOffset };
