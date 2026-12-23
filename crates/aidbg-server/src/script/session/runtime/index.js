// @ts-check
import { installApi, outputState } from "aidbg:runtime/api";
import { create_instructionCount, create_symbolLabel, jsonText } from "aidbg:runtime/bridge";
import { create_memory, readBytes, writeBytes } from "aidbg:runtime/memory";
import { threadStatePrototype, create_dbg, create_processIo, dispatch, expirePause, forgetPoints, stepResult, stopEvent } from "aidbg:runtime/dbg";
import { scriptTypes, create_m, create_typeMethods, create_typeProperties, create_valueKeys, descriptor } from "aidbg:runtime/types";
import { create_nativeValueHooks, create_valueHandler, summarize, valueAtIndex, valueJsonBudget } from "aidbg:runtime/value";
import { makeConsole } from "aidbg:runtime/console";
import { makeFormat } from "aidbg:runtime/format";
import { clearTimeout, createCompletion, flushCompletions, queueMicrotask, setTimeout, sleep } from "aidbg:runtime/timers";
function createJsState() { return Object.create(null); }
const jsState = createJsState();

"use strict";

function getter(proto, key) {
    const get = Object.getOwnPropertyDescriptor(proto, key)?.get;
    if (!get) throw new TypeError("missing intrinsic getter " + key);
    return get;
}
const arrayBufferLength = getter(ArrayBuffer.prototype, "byteLength");

const apply = Reflect.apply;

const typedArrayBuffer = getter(Object.getPrototypeOf(Uint8Array.prototype), "buffer");

jsState.lookupTail = Promise.resolve();

const eventWaiters = new Map();

const outputWaiters = new Set();

const inputs = new Map();

const pointCallbacks = new Map();

const signals = new Map();

const exports = Object.create(null);

const stringify = JSON.stringify;

const parse = JSON.parse;

const hostErrors = new WeakSet();

function markHostError(error) {
    if (error instanceof Error) hostErrors.add(error);
    return error;
}

let host;
/** @param {string} name @param {number} [tid] @param {number} [probe] @param {string} [detail] @param {string} [stack] */
export function action(name, tid, probe, detail, stack) {
    // An observation must never turn a successful mutation into a failed one.
    try { host.action({name, tid, probe, detail, stack:stack ?? new Error().stack}); } catch (_) {}
}
function guarded(fn) {
    return (...args) => {
        try { return fn(...args); }
        catch (error) { throw markHostError(error); }
    };
}

export function lookupSymbol(address) {
    checkedWord(address);
    try { return jsState.inspect.symbolAt(address); }
    catch (error) { throw markHostError(error); }
}

const maxAddress = 0xffffffffffffffffn;

const maxInstructions = 1024;

const maxFormatBytes = 14 * 1024;

const instructionCount = create_instructionCount();

export const checkedWord = value => {
    if (typeof value !== "bigint" || value < 0n || value > maxAddress) {
        throw new RangeError("expected an unsigned 64-bit bigint");
    }
    return value;
};
const word = value => "0x" + checkedWord(value).toString(16);

const symbolLabel = create_symbolLabel();

// QuickJS can retain a signed limb in BigInt.asUintN at an exact limb width.
const unsignedBits = (width, value) => value & ((1n << BigInt(width)) - 1n);

const checkedAddress = at => typeof at === "string" ? at : checkedWord(at);

const addr = (address, offset) => checkedWord(address + BigInt(offset));

const integer = (value, description) => {
    if (typeof value === "bigint") value = Number(value);
    if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(description);
    return value;
};

const timers = new Map();

const abortSignals = new WeakMap();

class AbortController {
    signal;
    constructor() {
        const state = {aborted:false, reason:undefined, listeners:new Set()};
        const signal = Object.freeze({
            get aborted() { return state.aborted; },
            get reason() { return state.reason; },
        });
        abortSignals.set(signal,state);
        Object.defineProperty(this,"signal",{value:signal,writable:false,configurable:false,enumerable:false});
    }
    abort(reason = new Error("operation aborted")) {
        const state = abortSignals.get(this.signal);
        if (state.aborted) return;
        state.aborted = true;
        state.reason = reason;
        for (const notify of state.listeners) notify();
        state.listeners.clear();
    }
}

const selection = () => host.selection(null);

const view = bytes => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

const little = endian => {
    if (endian !== undefined && endian !== "le" && endian !== "be") throw new TypeError("invalid byte order");
    return endian !== "be";
};

const readScalarAt = (native, width) => (at, endian) =>
    view(readBytes(at, width))["get" + native](0, little(endian));
const writeScalarAt = (native, width) => (at, value, endian) => {
    const bytes = new Uint8Array(width);
    view(bytes)["set" + native](0, value, little(endian));
    writeBytes(at, bytes);
};

const memory = Object.freeze({
    ...create_memory(),
    readInt8: readScalarAt("Int8", 1), writeInt8: writeScalarAt("Int8", 1),
    readUint8: readScalarAt("Uint8", 1), writeUint8: writeScalarAt("Uint8", 1),
    readInt16: readScalarAt("Int16", 2), writeInt16: writeScalarAt("Int16", 2),
    readUint16: readScalarAt("Uint16", 2), writeUint16: writeScalarAt("Uint16", 2),
    readInt32: readScalarAt("Int32", 4), writeInt32: writeScalarAt("Int32", 4),
    readUint32: readScalarAt("Uint32", 4), writeUint32: writeScalarAt("Uint32", 4),
    readInt64: readScalarAt("BigInt64", 8), writeInt64: writeScalarAt("BigInt64", 8),
    readUint64: readScalarAt("BigUint64", 8), writeUint64: writeScalarAt("BigUint64", 8),
    readPointer: readScalarAt("BigUint64", 8), writePointer: writeScalarAt("BigUint64", 8),
    readFloat32: readScalarAt("Float32", 4), writeFloat32: writeScalarAt("Float32", 4),
    readFloat64: readScalarAt("Float64", 8), writeFloat64: writeScalarAt("Float64", 8),
});

const protection = prot => {
    if (!["none","r","w","x","rw","rx","wx","rwx"].includes(prot)) throw new TypeError("invalid memory protection");
    return prot;
};

const encodeRegister = value => {
    if (typeof value === "bigint") return checkedWord(value);
    if (typeof value === "number" || value instanceof Uint8Array) return value;
    throw new TypeError("expected a bigint, number or Uint8Array register");
};

const annotations = new Map();

const refinements = new Map();

const dwarfIdentities = new WeakMap();

const symbol = row => Object.freeze(row);

const processIo = create_processIo();

const syscallCatches = new Map();

jsState.nextSyscallCatch = 0;

const dbg = create_dbg();

// Type descriptors carry layout. Every value has its own storage and thread binding.
const types = new WeakMap(), values = new WeakMap();

jsState.prettyPrinters = new WeakMap();

const activePrinters = new WeakSet();

const valueKeys = create_valueKeys();

const valueStore = value => values.get(value) ?? jsState.lookupNativeValue(value);

const typeInfo = type => {
    const info = types.get(type);
    if (!info) throw new TypeError("expected a TypeSystem descriptor");
    return info;
};

const rounded = (size, align) => integer(Math.ceil(size / align) * align, "type layout exceeds safe integer range");

const alignment = value => {
    const align = integer(value, "invalid alignment");
    if (!align || align > 2 ** 30 || (align & (align - 1))) throw new RangeError("alignment must be a positive power of two");
    return align;
};

const scalarSpec = {
    u8:["Uint8",1], i8:["Int8",1], u16:["Uint16",2], i16:["Int16",2],
    u32:["Uint32",4], i32:["Int32",4], u64:["BigUint64",8], i64:["BigInt64",8],
    f32:["Float32",4], f64:["Float64",8], ptr:["BigUint64",8],
};

const scalarDescriptors = {};



const typeMethods = create_typeMethods();

const boundTypeMethods = new WeakMap();

const typeProperties = create_typeProperties();

for (const [name,method] of Object.entries(typeMethods)) {
    typeProperties[name] = {enumerable:true, get() {
        let methods = boundTypeMethods.get(this);
        if (!methods) boundTypeMethods.set(this,methods = Object.create(null));
        return methods[name] ??= method.bind(undefined,this);
    }};
}

const scalar = kind => scalarDescriptors[kind] ??= descriptor({
    kind:"scalar", scalar:kind, size:scalarSpec[kind][1], align:scalarSpec[kind][1],
});

// Each member occupies [display name, type, byte offset]. The lookup table
    // stores indices into this array, including promoted and refined members.
const memberType = 1, memberOffset = 2, memberStride = 3;

const lookupOnlyMember = Symbol();


const m = create_m();

const voidType = descriptor({kind:"void"});


for (const kind of Object.keys(scalarSpec)) if (kind !== "ptr") m[kind] = () => scalar(kind);

Object.freeze(m);

const isIndexed = kind => kind === "ptr" || kind === "array";

const arrayIndex = key => typeof key === "string" && /^(?:0|[1-9][0-9]*)$/.test(key);

const summarizeValue = store => jsonText(summarize(store[valueKeys.value], valueJsonBudget()));

const uncheckedIndex = (store,index) => valueAtIndex(store,index,false);

const derefPointer = store => valueAtIndex(store,0,false);

const valueTargets = new WeakMap();

const missingValueProperty = Symbol();

class UnreadableValue extends Error {
    constructor(address, reason) {
        super(reason);
        this.address = address;
    }
}

const valueHandler = create_valueHandler();

const nativeValueHooks = create_nativeValueHooks();

const dwarfTypes = new Map();

const standardPreviews = new WeakMap();

const dwarfTypeFinalizer = new FinalizationRegistry(([key,ref]) => {
    if (dwarfTypes.get(key) === ref) dwarfTypes.delete(key);
});

export default {
    installApi, threadStatePrototype,
    jsonBigInt() { action("jsonBigInt"); },
    nativeValueKeys: valueKeys,
    nativeValueHooks,
    installCompactValue(create, lookup, keys) {
        jsState.createCompactValue = create;
        jsState.lookupNativeValue = lookup;
        jsState.compactValueKeys = keys;
    },
    installInspection(api) { jsState.inspect = api; },
    installDisassembly(api) { jsState.disassembly = api; },
    installMemory(read, readInto, heap, write) {
        jsState.write = write;
        jsState.nativeReadBytes = read;
        jsState.nativeReadInto = readInto;
        jsState.heapInfo = heap;
    },
    initialize(bindings, architecture, generation, resolveSymbols, search, lookup, addressSpace = generation) {
        jsState.typeRevision = bindings.typeRevision ?? addressSpace;
        jsState.coreSearch = search;
        jsState.backgroundSymbols = resolveSymbols;
        jsState.backgroundLookup = lookup;
        host = Object.fromEntries(Object.entries(bindings).map(([key, fn]) => [key, guarded(fn)]));
        jsState.arch = architecture; jsState.targetGeneration = generation; jsState.addressGeneration = addressSpace;
        const scope = new Proxy(exports,{
            get(target,key) { return target[key]?.[key]; },
            set() { return false; },
            deleteProperty() { return false; },
            defineProperty() { return false; },
            setPrototypeOf() { return false; },
            preventExtensions() { return false; },
            getOwnPropertyDescriptor(target,key) {
                return Object.hasOwn(target,key)
                    ? {configurable:true,enumerable:true,value:target[key][key]}
                    : undefined;
            },
        });
        for (const [name,value] of Object.entries({dbg,m,$:scope,__aidbgOutput(id,generation) { const prepared = jsState.prepared;
            if (prepared?.id === id) jsState.prepared = undefined;
            const state = outputState(id, generation);
            return [makeConsole(state),makeFormat(state),prepared?.id === id ? prepared.types : m]; },setTimeout,clearTimeout,queueMicrotask,sleep,createCompletion,AbortController})) {
            Object.defineProperty(globalThis,name,{value});
        }
    },
    prepareTypes(id,rows) {
        jsState.prepared = {id,types:scriptTypes(rows)};
    },
    pollWaiters() {
        flushCompletions();
        for (const check of outputWaiters) check();
    },
    fireTimer(id) {
        const timer = timers.get(id);
        if (!timer) return;
        timers.delete(id);
        queueMicrotask(timer.callback);
    },
    eventResult(id, data) {
        const entry = eventWaiters.get(id);
        if (!entry) return;
        eventWaiters.delete(id);
        entry.resolve(stopEvent(data));
    },
    input(handler, ok, text) {
        const entry = inputs.get(handler);
        if (!entry) return;
        inputs.delete(handler);
        if (ok) entry.resolve(text);
        else entry.reject(new Error(text));
    },
    dispatch, expirePause, stepResult,
    callResult(value, issue) {
        const pending = pendingCall;
        pendingCall = undefined;
        if (issue) pending.reject(new Error(issue));
        else pending.resolve(value);
    },
    forgetPoints(ids, addressChanged, exited, retired) {
        for (const tid of retired) syscallCatches.delete(tid);
        if (exited) {
            forgetPoints();
            syscallCatches.clear();
            dwarfTypes.clear();
            return;
        }
        if (addressChanged) {
            // Only deferred symbol probes are rebound by the engine.
            for (const [id, probe] of pointCallbacks) if (!probe.pending) forgetPoints([id]);
            dwarfTypes.clear();
            return;
        }
        forgetPoints(ids);
    },
    publish(namespace, keys) { for (const key of keys) exports[key] = namespace; },
    reset() {
        expirePause();
        for (const timer of timers.values()) timer.cancel?.();
        timers.clear();
        for (const waiter of eventWaiters.values()) waiter.reject(new Error("target changed"));
        eventWaiters.clear();
        forgetPoints();
        syscallCatches.clear();
        signals.clear();
        jsState.prettyPrinters = new WeakMap();
        dwarfTypes.clear();
        annotations.clear();
        refinements.clear();
        for (const key of Object.keys(exports)) delete exports[key];
    },
};

export { UnreadableValue, abortSignals, activePrinters, addr, alignment, annotations, apply, arrayBufferLength, arrayIndex, checkedAddress, dbg, derefPointer, dwarfIdentities, dwarfTypeFinalizer, dwarfTypes, encodeRegister, eventWaiters, hostErrors, inputs, instructionCount, integer, isIndexed, jsState, lookupOnlyMember, m, maxAddress, maxFormatBytes, maxInstructions, memberOffset, memberStride, memberType, memory, missingValueProperty, outputWaiters, parse, pointCallbacks, processIo, protection, refinements, rounded, host, scalar, scalarSpec, selection, signals, standardPreviews, stringify, summarizeValue, symbol, symbolLabel, syscallCatches, timers, typeInfo, typeMethods, typeProperties, typedArrayBuffer, types, uncheckedIndex, unsignedBits, valueHandler, valueKeys, valueStore, valueTargets, values, view, voidType, word };

let pendingCall;
export function waitCall() {
    return new Promise((resolve, reject) => { pendingCall = {resolve, reject, context:host.contextId()}; });
}
export function waitingInCall(key) { return key !== undefined && pendingCall?.context === key; }
