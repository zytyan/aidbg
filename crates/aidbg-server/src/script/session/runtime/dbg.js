// @ts-check
/** @import { AddressSymbol, BreakpointOptions, ControlledThread, Debugger, ModuleAddressMatch, SymbolMatch, Thread } from "aidbg:contract" */
import { checkedWord, lookupSymbol, annotations, checkedAddress, dbg, encodeRegister, eventWaiters, hostErrors, inputs, instructionCount, integer, jsState, locksScheduler, memory, outputWaiters, parse, pointCallbacks, processIo, protection, host, selection, signals, stringify, symbol, syscallCatches, timers } from "aidbg:runtime/index";
import { dwarfRows, dwarfType, immediateWatch } from "aidbg:runtime/dwarf_types";
import { fromUtf8, jsonText, nativeDisassembly } from "aidbg:runtime/bridge";
import { checkedFallback } from "aidbg:runtime/format";
import { clearTimeout, reportError, setTimeout } from "aidbg:runtime/timers";

function mapping(row) { return Object.freeze(row); }
function variable(row) { return Object.freeze(row); }
function frame(raw) {
    const {handle, ...row} = raw;
    for (const key of ["locals", "parameters", "unavailableLocals", "unavailableParameters"]) {
        if (row[key] === undefined) continue;
        Object.values(row[key]).forEach(Object.freeze);
        Object.freeze(row[key]);
    }
    if (row.inlineFrames) { row.inlineFrames.forEach(Object.freeze); Object.freeze(row.inlineFrames); }
    Object.freeze(row.module);
    Object.freeze(row.symbolMatch);
    Object.freeze(row.missingDebugSections);
    row.sp ??= 0n;
    row.fp ??= 0n;
    return Object.freeze(row);
}

async function resolveInBackground(id) {
    const generation = jsState.targetGeneration();
    const result = await jsState.backgroundSymbols(id);
    if (generation !== jsState.targetGeneration()) throw new Error("debugger target changed");
    return snapshot(result);
}

async function queueLookup(lookup) {
    const generation = jsState.addressGeneration();
    const verify = () => {
        if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
    };
    // Keep at most one queued native lookup per session, including callers
    // using Promise.all. Waiting callers remain ordinary QuickJS promises.
    const pending = jsState.lookupTail.then(() => {
        verify();
        return lookup();
    });
    jsState.lookupTail = pending.then(() => {}, () => {});
    try {
        const result = await pending;
        verify();
        return result;
    } catch (error) {
        if (error instanceof Error) hostErrors.add(error);
        throw error;
    }
}

async function queryInBackground(operation, input) {
    return (await queueLookup(() => jsState.backgroundLookup({method:operation,input}))) ?? null;
}

function captureSnapshot(options) {
    const request = typeof options === "object" ? options : {tid:options};
    const raw = host.snapshot(request);
    // Rust restores only temporary stops before this first RPC returns.
    return snapshot(raw.symbolStatus === "deferred"
        ? host.snapshotSymbols(raw.snapshotId) : raw);
}

function snapshot(raw) {
    return Object.freeze({...raw, mappings:Object.freeze((raw.mappings ?? []).map(mapping)),
        threads:Object.freeze(raw.threads.map(thread => Object.freeze({...thread,
            registers:Object.freeze(thread.registers), frames:Object.freeze(thread.frames.map(frame)),
            locals:Object.freeze(thread.locals.map(variable)),
        }))),
    });
}

function stopEvent(row) {
    if (row.kind === "syscall") {
        row.args = Object.freeze(row.args);
        if (row.result == null) { delete row.result; delete row.failed; }
        if (row.name == null) delete row.name;
        if (row.pathname == null) delete row.pathname;
        if (row.parameterNames == null) delete row.parameterNames;
        else Object.freeze(row.parameterNames);
        if (row.parameters == null) delete row.parameters;
        else row.parameters = Object.freeze(row.parameters.map(parameter => parameter && Object.freeze(parameter)));
    }
    if (row.kind === "signal") {
        const {tid, sequence} = row, generation = jsState.targetGeneration();
        Object.defineProperty(row, "passToTarget", {
            value(pass) { host.passSignal({tid, sequence, generation, pass}); },
        });
    }

    if (row.length != null) {
        if (row.before != null) row.before = immediateWatch(row.length, row.before);
        else delete row.before;
        if (row.after != null) row.after = immediateWatch(row.length, row.after);
        else delete row.after;
        if (row.access == null) delete row.access;
    }
    return Object.freeze(row);
}

function waitEvent(options, callback) {
    let args = options;
    if (callback?.active) {
        if (options.kind !== "hit") {
            throw new Error("finish the current callback before waiting for another stop");
        }
        if (callback.signal && callback.pass === undefined) {
            throw new Error("call passToTarget before waiting for the next hit");
        }
        args = {...options, handoff:callback.token, handoffTid:callback.tid,
            pass:callback.pass};
    }
    const id = host.eventWait({...args, scriptStack: new Error().stack});
    if (callback?.active) callback.active = false;
    return new Promise((resolve, reject) => eventWaiters.set(id, {resolve, reject}));
}

function ask(payload, timeoutMs, tid) {
    if (payload == null || typeof payload !== "object") throw new TypeError("ask requires a JSON object or array");
    if (timeoutMs !== undefined && (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 86400000)) {
        throw new RangeError("invalid timeoutMs");
    }
    const handler = host.ask({payload:parse(jsonText(payload)), timeoutMs, tid, scriptStack: new Error().stack});
    return new Promise((resolve, reject) => inputs.set(handler,{resolve,reject}));
}

function scope(tid) {
    if (tid === undefined || tid === "all") return undefined;
    if (!Number.isSafeInteger(tid) || tid <= 0 || tid > 0x7fffffff) throw new RangeError("invalid thread ID");
    return tid;
}

/** @param {number | "all"} [tid] */
async function continueForStop(tid = "all", options = {}) {
    const {until:predicate, timeoutMs = 180000} = options;
    if (predicate !== undefined && typeof predicate !== "function") throw new TypeError("expected a stop predicate");
    scope(tid);
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 86400000) throw new RangeError("invalid timeoutMs");
    const deadline = host.clock() + timeoutMs;
    while (true) {
        const event = await waitEvent({kind:"stop", tid:scope(tid), resume:true, pausedOnly:options.pausedOnly,
            timeoutMs:Math.max(0,deadline-host.clock())}, jsState.callbackContext);
        if (["exit","ended","timeout"].includes(event.kind)) return event;
        if (predicate === undefined) return event;
        if (event.kind === "signal" && event.paused) return event;
        if (event.paused && predicate?.(event) === true) return event;
        if (event.paused) host.continue(event.tid);
        if (host.clock() >= deadline) return Object.freeze({kind:"timeout"});
    }
}

/** @overload
 * @param {number} tid
 * @returns {Thread}
 */
/** @overload
 * @param {number} tid
 * @param {true} controlled
 * @param {object} [callback]
 * @returns {ControlledThread}
 */
function makeThread(tid, controlled = false, callback) {
    const generation = jsState.targetGeneration();
    let identity;
    try { identity = host.identity(tid); } catch (_) {}
    const exists = () => {
        if (generation !== jsState.targetGeneration() || identity === undefined) return false;
        try { return host.identity(tid) === identity && jsState.inspect.threadStatus(tid) !== "Unexists"; }
        catch (_) { return false; }
    };
    const check = () => { if (!exists()) throw new Error("thread no longer exists"); };
    const access = (fn, fields = {}) => { check(); return fn({...fields, tid}); };
    const registers = full => { check(); return host.registers(tid, full); };
    const writeRegisters = values => { check(); host.writeRegisters(tid, values); };
    const checkControl = () => {
        if (callback && !callback.active) throw new Error("the callback no longer controls this stop");
    };
    const control = (fn, fields = {}) => {
        checkControl();
        if (fn === host.step) fields.locked = locksScheduler(fields.mode);
        return access(fn, fields);
    };
    const proxy = full => new Proxy(Object.create(null), {
        get(_, name) { return registers(full)[name]; },
        set(_, name, value) { writeRegisters({[name]:encodeRegister(value)}); return true; },
        ownKeys() { return Object.keys(registers(full)); },
        getOwnPropertyDescriptor(_, name) {
            const value = registers(full)[name];
            return value === undefined ? undefined : {enumerable:true, configurable:true, writable:true, value};
        },
    });
    const thread = {
        get tid() { check(); return tid; },
        get status() { return exists() ? jsState.inspect.threadStatus(tid) : "Unexists"; },
        get registers() { check(); return proxy(false); },
        set registers(values) { writeRegisters(Object.fromEntries(Object.entries(values).map(([k,v]) => [k,encodeRegister(v)]))); },
        get fullRegisters() { check(); return proxy(true); },
        set fullRegisters(values) { this.registers = values; },
        eval(expr, {frame = 0} = {}) {
            const result = access(host.eval, {expr, frame:integer(frame, "invalid frame index")});
            return result;
        },
        backtrace(limit) {
            check();
            const count = Number.isSafeInteger(limit) && limit >= 0 ? Math.min(limit, 1024) : 64;
            return Object.freeze(jsState.inspect.frames(tid, count).map(frame));
        },
        locals() { check(); return host.locals(tid).map(variable); },
        async waitThreadStop(timeoutMs) {
            return waitEvent({kind:"stop",tid,timeoutMs}, callback?.active ? callback : jsState.callbackContext);
        },
        async waitThreadExit(timeoutMs) {
            return waitEvent({kind:"thread_exit",tid,timeoutMs}, callback?.active ? callback : jsState.callbackContext);
        },
        passToTarget(pass) {
            check();
            host.passSignal({tid, generation, pass});
        },
        async ask(payload, timeoutMs) {
            check();
            return ask(payload,timeoutMs,tid);
        },
        injectSyscall(id, ...args) { return access(host.syscall, {number:checkedWord(id), args:args.map(v=>BigInt.asUintN(64,BigInt(v)))}); },
    };
    if (!controlled) return Object.freeze(thread);
    /** @type {ControlledThread} */
    const active = Object.assign(thread, {
        async nextHit(timeoutMs) {
            check();
            return waitEvent({kind:"hit",tid,timeoutMs,resume:true,fresh:true},callback);
        },
        async step(count) { control(host.step, {mode:"step", count}); },
        async next(count, fallback = selection().fallback) {
            control(host.step, {mode:"next", count, scratchpad:checkedFallback(fallback) === "scratchpad"});
        },
        async nextBranch(count) { control(host.step, {mode:"branch", count}); },
        async nextCall(count, follow) { control(host.step, {mode:"call", count, follow}); },
        async finish() { control(host.step, {mode:"finish"}); },
        async until(at) { control(host.step, {mode:"until", at:checkedWord(at)}); },
        recordBranch(allReg = false) { checkControl(); check(); host.recordBranch(tid, allReg); },
        async allocate(size, prot = "rw") { return control(host.allocate, {size, prot:protection(prot)}); },
        async free(address, size) { control(host.free, {address:checkedWord(address), size}); },
        async protect(address, size, prot) { control(host.protect, {address:checkedWord(address), size, prot:protection(prot)}); },
    });
    return Object.freeze(active);
}

/** @param {BreakpointOptions & {module?:string}} [options] */
function install(type, at, callback, options = {}) {
    if (callback != null && typeof callback !== "function") throw new TypeError("expected breakpoint callback");
    const {condition, ...targetOptions} = options ?? {};
    if (condition !== undefined && typeof condition !== "function") throw new TypeError("expected breakpoint condition");
    const generation = jsState.targetGeneration();
    const id = host.pointId();
    const pending = type === "pending";
    const address = pending
        ? host.addPendingPoint({id, name:at, ...targetOptions})
        : host.addPoint({id, kind:type, at:typeof at==="string"?at:checkedWord(at), ...targetOptions});
    const change = (remove,enable = false) => {
        if (generation !== jsState.targetGeneration()) throw new Error("breakpoint no longer exists");
        host.point({id, remove, enable});
        if (remove) pointCallbacks.delete(id);
    };
    const point = Object.freeze({
        id, type:pending ? "software_breakpoint" : type,
        get address() {
            if (!pending) return address;
            if (generation !== jsState.targetGeneration()) return null;
            const bound = host.pendingPointAddress(id);
            return bound ?? null;
        },
        get tid() {
            if (generation !== jsState.targetGeneration()) return Object.freeze([]);
            return Object.freeze(targetOptions.tid === undefined ? jsState.inspect.threads() : [targetOptions.tid]);
        },
        get callback() { return callback; },
        set callback(value) {
            if (typeof value !== "function") throw new TypeError("expected breakpoint callback");
            callback = value;
        },
        disable() { change(false); },
        enable() { change(false,true); },
        remove() { change(true); },
    });
    pointCallbacks.set(id, {point, condition});
    return point;
}

function storageAddress(rule) {
    return host.resolveStorage({buildId:rule.buildId,offset:checkedWord(rule.offset ?? 0n),symbol:rule.symbol,
        instance:rule.instance === undefined ? undefined : checkedWord(rule.instance)});
}

function annotationAt(address) {
    if (!annotations.size) return;
    const loc = host.storageLocation(checkedWord(address));
    if (!loc) return;
    const matches = annotations.get(loc.buildId + ":" + loc.offset);
    if (!matches) return;
    const rule = matches.get(loc.instance) ?? matches.get("*");
    if (rule && storageAddress(rule.location) === address) return rule;
}

function create_processIo() {
    return Object.freeze({
        stdin:Object.freeze({
            write:data => host.stdio({operation:"write",data}),
            close:() => {host.stdio({operation:"close"});},
        }),
        stdout:Object.freeze({read:() => host.stdio({operation:"stdout"})}),
        stderr:Object.freeze({read:() => host.stdio({operation:"stderr"})}),
        combinedOutErr:Object.freeze({read:() => host.stdio({operation:"combined"})}),
    });
}

/** @returns {Debugger} */
function create_dbg() {
    /** @type {Debugger} */
    const api = {
        elfInfo(options = {}) {
            const {address, instance, ...query} = options;
            return host.elfInfo({
                ...query,
                address: address === undefined ? undefined : checkedAddress(address),
                instance: instance === undefined ? undefined : checkedAddress(instance),
            });
        },
        get arch() { return jsState.arch; },
        endian:"le",
        get pid() { return host.pid(); },
        process:processIo,
        selection:() => ({tid:jsState.callbackTid ?? selection().tid ?? dbg.pid,index:jsState.callbackTid === undefined ? selection().index : 0}),
        monotonicMs:() => host.monotonic(),
        /** @template T
         * @overload
         * @param {() => PromiseLike<T>} operation
         * @returns {Promise<{value:T, elapsedMs:number}>}
         */
        /** @template T
         * @overload
         * @param {() => T} operation
         * @returns {{value:T, elapsedMs:number}}
         */
        measure(operation) {
            const start = dbg.monotonicMs();
            const finish = value => ({value,elapsedMs:dbg.monotonicMs() - start});
            const result = operation();
            return typeof result?.then === "function" ? Promise.resolve(result).then(finish) : finish(result);
        },
        resources:Object.freeze({
            context:() => host.resourceContext(),
            pressure(tid = dbg.pid, previous) {
                const sample = host.resourcePressure(integer(tid,"invalid tid"));
                if (previous !== undefined) {
                    if (!sample.startTicks || previous.startTicks !== sample.startTicks || previous.tid !== tid)
                        throw new Error("delay samples must identify the same thread instance");
                    sample.delta = {};
                    for (const key of ["cpuRunNs","cpuWaitNs","cpuTimeslices","blockIoDelayTicks","cpuDelayNs","blockIoDelayNs","swapInDelayNs","reclaimDelayNs"]) {
                        if (previous[key] != null && sample[key] != null) {
                            const diff = BigInt(sample[key]) - BigInt(previous[key]);
                            if (diff >= 0n) sample.delta[key] = diff.toString();
                        }
                    }
                }
                return sample;
            },
            ipc:() => host.resourceIpc(),
            locks:fd => host.resourceLocks(integer(fd,"invalid fd")),
            fds:() => host.resourceFds(undefined),
            thread:tid => host.resourceThread(integer(tid,"invalid tid")),
            mapping:(address, {pages = false} = {}) => host.resourceMapping(checkedWord(address),pages) ?? null,
            fd(fd) {
                const {items,issues} = host.resourceFds(integer(fd,"invalid fd"));
                const item = items[0];
                if (issues.length) item.issues = [...(item.issues ?? []),...issues];
                return item;
            },
        }),
        memory,
        thread:tid => makeThread(tid),
        threads:() => Object.freeze(jsState.inspect.threads().map(tid => makeThread(tid))),
        mappings:() => Object.freeze(host.mappings().map(mapping)),
        snapshotSync:captureSnapshot,
        async snapshot(options) {
            const request = typeof options === "object" ? options : {tid:options};
            const generation = jsState.targetGeneration();
            // Give the caller its Promise before entering the bounded stop operation.
            await Promise.resolve();
            if (generation !== jsState.targetGeneration()) throw new Error("debugger target changed");
            const raw = host.snapshot(request);
            if (raw.symbolStatus !== "deferred") return snapshot(raw);
            return resolveInBackground(raw.snapshotId);
        },
        snapshotSymbols:resolveInBackground,
        async backtraceAll() {
            const {threads, incomplete} = await dbg.snapshot({syncSymbols:true});
            return Object.freeze({threads, incomplete});
        },
        async traceHits(at, options = {}) {
            const {tid, timeoutMs, limit = 1024} = options;
            if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1024) {
                throw new RangeError("trace hit limit must be in 1..=1024");
            }
            const generation = jsState.targetGeneration();
            const hits = [];
            const point = dbg.softwareBreakpoint(at, hit => {
                hits.push(Object.freeze({tid:hit.thread.tid, hitCount:hit.hitCount}));
                if (hits.length >= limit) hit.pause();
                else hit.continue();
            }, tid);
            let stop;
            try {
                stop = await continueForStop("all", {timeoutMs, pausedOnly:true});
                return Object.freeze({stop, hits:Object.freeze(hits), limitReached:hits.length >= limit});
            } finally {
                if (generation === jsState.targetGeneration()) {
                    if (stop?.kind === "exit" || stop?.kind === "ended") pointCallbacks.delete(point.id);
                    else point.remove();
                }
            }
        },
        async waitOutput(tid, timeoutMs = 180000) {
            tid = integer(tid, "invalid thread ID");
            const timeout = integer(timeoutMs, "invalid output timeout");
            if (timeout > 86400000) throw new RangeError("invalid output timeout");
            return new Promise((resolve, reject) => {
                let timer;
                const done = () => {
                    outputWaiters.delete(check);
                    if (timer !== undefined) clearTimeout(timer);
                };
                const check = (expired = false) => {
                    if (!outputWaiters.has(check)) return;
                    try {
                        const result = host.waitOutput(tid);
                        const ready = result.stdout || result.stderr || result.truncated || result.released ||
                            result.ended || result.exitCode !== undefined || result.exitSignal !== undefined;
                        if (!ready && !expired) return;
                        done();
                        resolve(Object.freeze({...result, timedOut:!ready}));
                    } catch (error) { done(); reject(error); }
                };
                outputWaiters.add(check);
                check(timeout === 0);
                if (outputWaiters.has(check)) {
                    try { timer = setTimeout(() => check(true), timeout); }
                    catch (error) { done(); reject(error); return; }
                    timers.get(timer).cancel = () => { outputWaiters.delete(check); reject(new Error("target changed")); };
                }
            });
        },
        async pauseThread(tid) {
            if (scope(tid) === undefined) throw new TypeError("pauseThread requires a numeric thread ID");
            return makeThread(host.pause(tid)[0], true);
        },
        async pauseAll() {
            return host.pause("all").map(tid => makeThread(tid, true));
        },
        resumeThread(tid) {
            if (scope(tid) === undefined) throw new TypeError("resumeThread requires a numeric thread ID");
            host.continue(tid);
        },
        resumeAll() { host.continue("all"); },
        continueForStop,
        async waitExit(timeoutMs) { return waitEvent({kind:"process_exit",timeoutMs},jsState.callbackContext); },
        async waitStops(limit, timeoutMs) { return waitEvent({kind:"batch",limit,timeoutMs},jsState.callbackContext); },
        async ask(payload, timeoutMs) { return ask(payload,timeoutMs,jsState.callbackTid); },
        async detach() { host.detach({scriptStack: new Error().stack}); },
        setForkPolicy(mode) { host.setForkPolicy(mode); },
        scriptHeap() { return jsState.heapInfo(); },
        setScriptHeapLimit(bytes) { return jsState.heapInfo(integer(bytes, "invalid script heap limit")); },
        attachBtf(file) { return host.attachBtf(file); },
        attachDwarf(file, position) {
            if (position !== undefined && typeof position !== "bigint" &&
                (!position || typeof position !== "object" || Array.isArray(position))) {
                throw new TypeError("expected an ELF load bias or a section address map");
            }
            const encoded = position === undefined ? undefined : typeof position === "bigint" ? checkedWord(position) :
                Object.fromEntries(Object.entries(position).map(([section,address]) => [section,checkedWord(address)]));
            host.attachDwarf(file,encoded);
        },
        catchSyscall(tid, phase, callback) {
            const key = scope(tid) ?? "all";
            if (callback != null && typeof callback !== "function") throw new TypeError("expected a syscall callback");
            const catchId = jsState.nextSyscallCatch++;
            host.catchSyscall({tid:key, phase:phase ?? undefined, catchId});
            if (phase == null) syscallCatches.delete(key);
            else syscallCatches.set(key, {id:catchId, callback});
        },
        async kill(signal) { host.kill({signal, scriptStack: new Error().stack}); },
        async prepare() { host.prepare(); },
        async prepareScratchPad() { host.prepareScratchPad(); },
        onSignal(signal, callback) {
            if (callback != null && typeof callback !== "function") throw new TypeError("expected signal callback");
            const n = host.signal(signal, callback == null);
            if (callback == null) signals.delete(n);
            else signals.set(n, callback);
        },
        lineToAddr(file,line) {
            /** @type {bigint | undefined} */
            const result = host.lineToAddr(file,line);
            return result ?? null;
        },
        /** @overload
         * @param {bigint} address
         * @returns {(NonNullable<ReturnType<Debugger["rtti"]>> & {vtable:bigint}) | null}
         */
        /** @overload
         * @param {bigint} address
         * @param {{allowStripped:boolean}} options
         * @returns {ReturnType<Debugger["rtti"]>}
         */
        rtti(address, {allowStripped = false} = {}) {
            const vptr = memory.readPointer(address);
            if (vptr < 16n || vptr % 8n) return null;
            const table = dbg.symbolAt(vptr);
            if (table?.match === "within" && table.offset >= 16n && table.name.startsWith("_ZTV")) {
                const typeInfo = memory.readPointer(vptr - 8n);
                if (!typeInfo) return null;
                const info = dbg.symbolAt(typeInfo);
                if (info?.match === "exact" && info.name === "_ZTI" + table.name.slice(4)) {
                    const offsetToTop = memory.readInt64(vptr - 16n);
                    const object = address + offsetToTop;
                    if (object < 0n || object > 0xffffffffffffffffn) return null;
                    return {object,offsetToTop,vptr,vtable:table.address,typeInfo,typeSymbol:info.name,
                        typeName:info.demangledName?.replace(/^typeinfo for /,"")};
                }
            }
            if (!allowStripped) return null;
            const maps = dbg.mappings();
            const readOnly = (at, bytes) => maps.find(m => m.prot.startsWith("r--") &&
                m.name.startsWith("/") && m.start <= at && at + bytes <= m.end);
            if (!readOnly(vptr-16n,24n)) return null;
            try {
                const typeInfo = memory.readPointer(vptr-8n);
                if (!readOnly(typeInfo,16n)) return null;
                const meta = dbg.symbolAt(memory.readPointer(typeInfo));
                if (meta?.match !== "within" || meta.offset !== 16n ||
                    !/^_ZTVN10__cxxabiv1(?:17__class_type_info|20__si_class_type_info|21__vmi_class_type_info)E$/.test(meta.name))
                    return null;
                const offsetToTop = memory.readInt64(vptr-16n), object = address + offsetToTop;
                if (offsetToTop > 0n || object < 0n ||
                    !maps.some(m => m.prot.startsWith("r") && m.start <= object && address + 8n <= m.end)) return null;
                const primary = memory.readPointer(object);
                if (primary < 16n || !readOnly(primary-16n,24n) ||
                    memory.readInt64(primary-16n) !== 0n || memory.readPointer(primary-8n) !== typeInfo) return null;
                const namePtr = memory.readPointer(typeInfo+8n);
                // AArch64 linkers can place .rodata in the same RX LOAD as .text.
                const nameMap = maps.find(m => m.prot.startsWith("r-") && m.name.startsWith("/") &&
                    m.start <= namePtr && namePtr < m.end);
                if (!nameMap) return null;
                const size = Number(nameMap.end-namePtr > 1024n ? 1024n : nameMap.end-namePtr);
                const bytes = host.readPrefix({address:checkedWord(namePtr),length:size});
                const end = bytes.indexOf(0);
                if (end < 1) return null;
                // libstdc++ may prefix a non-unique type name with '*'.
                const encoded = fromUtf8(bytes.slice(0,end)).replace(/^\*/,"");
                const typeName = host.rttiTypeName(encoded);
                if (!typeName) return null;
                return {object,offsetToTop,vptr,vtable:null,typeInfo,typeSymbol:"_ZTI"+encoded,typeName};
            } catch {
                // Missing core pages and stale live observations cannot confirm RTTI.
                return null;
            }
        },
        /** @param {Parameters<Debugger["symbolAt"]>[0]} address
         * @returns {ReturnType<Debugger["symbolAt"]>}
         */
        symbolAt(address) {
            /** @type {Omit<SymbolMatch, "annotation"> | Omit<ModuleAddressMatch, "annotation"> | undefined} */
            const hit = lookupSymbol(address);
            if (hit === undefined) return null;
            const rule = annotationAt(address);
            if (!rule) return Object.freeze(hit);
            /** @satisfies {Pick<AddressSymbol, "annotation">} */
            const extra = {annotation:rule.location};
            return Object.freeze({...hit, ...extra});
        },
        substitutePath(from,to) {
            if (typeof from !== "string" || typeof to !== "string" || !from || !to) {
                throw new TypeError("expected source path prefixes");
            }
            host.substitutePath({from,to});
        },
        async addrToLine(address) { return queryInBackground("source", checkedWord(address)); },
        stringify(value) { return jsonText(value); },
        list(at, radius = 5, sourcePaths = []) {
            return host.listSource({address:checkedWord(typeof at === "bigint" ? at : at.lookupPc),
                radius:integer(radius,"invalid source context"), sourcePaths:[...sourcePaths, ...host.sourcePaths()]});
        },
        async getSymbol(name) {
            if (typeof name !== "string") throw new TypeError("expected a symbol name");
            const row = await queryInBackground("symbol", name);
            if (row === null) return null;
            const found = symbol(row);
            const rule = annotationAt(found.address);
            return rule ? Object.freeze({...found,annotation:rule.location}) : found;
        },
        async *iterSymbols(pattern) {
            if (!(pattern instanceof RegExp)) throw new TypeError("expected a regular expression");
            const matching = new RegExp(pattern.source, pattern.flags);
            const seen = new Set();
            function *matches(rows) {
                for (const row of rows) {
                    matching.lastIndex = 0;
                    if (!matching.test(row.name)) continue;
                    const key = stringify([row.name,row.address.toString(),row.module]);
                    if (!seen.has(key)) {
                        if (seen.size >= 65536) throw new RangeError("Too many symbols, narrow the pattern");
                        seen.add(key);
                        yield symbol(row);
                    }
                }
            }
            let cursor;
            do {
                const page = host.symbolPage(cursor);
                yield* matches(page.items);
                cursor = page.next;
            } while (cursor != null);
            yield* matches(host.linkedSymbols());
        },
        hardwareBreakpoint(at, callback, options) {
            return install("hardware_breakpoint", at, callback, typeof options === "number" ? {tid: options} : options);
        },
        pendingBreakpoint(name, callback, options) { return install("pending",name,callback,options); },
        softwareBreakpoint(at, callback, options) {
            return install("software_breakpoint", at, callback, typeof options === "number" ? {tid: options} : options);
        },
        hardwareWatchpoint(at, callback, options) { return install("hardware_watchpoint",at,callback,options); },
        softwareWatchpoint(at, callback, options) { return install("software_watchpoint",at,callback,options); },
        disassemble(at, count) {
            return nativeDisassembly("read", checkedAddress(at), instructionCount(count));
        },
        async linkObjAt(path, address) { host.linkObjAt(path, checkedWord(address)); },
        coredump(path, kind) { host.coredump({path, kind}); },
        async *iterDwarfTypes(pattern) {
            if (!(pattern instanceof RegExp)) throw new TypeError("expected a regular expression");
            for (const row of dwarfRows("*")) {
                pattern.lastIndex = 0;
                if (pattern.test(row.name)) yield dwarfType(row);
            }
        },
        async *getDwarfTypes(name) {
            for (const row of dwarfRows(name,true)) yield dwarfType(row);
        },
    };
    return Object.freeze(api);
}

async function dispatch(tid, token, events) {
    const generation = jsState.targetGeneration();
    /** @type {{tid:number, token:typeof token, active:boolean, pause:boolean|null, signal:boolean, pass:boolean|undefined}} */
    const context = {tid,token,active:true,pause:null,signal:false,pass:undefined};
    let skippedPoint = false, matchedPoint = false;
    const thread = makeThread(tid, true, context);
    const check = () => {
        if (!context.active || jsState.targetGeneration() !== generation) throw new Error("the callback no longer controls this stop");
    };
    try {
        for (const event of events) {
            if (!context.active || jsState.targetGeneration() !== generation) return;
            let result;
            const previousContext = jsState.callbackContext, previousTid = jsState.callbackTid;
            jsState.callbackContext = context;
            jsState.callbackTid = tid;
            try {
                if (event.kind === "syscall") {
                    const installed = [syscallCatches.get(tid), syscallCatches.get("all")]
                        .find(catchpoint => catchpoint?.id === event.catchId);
                    if (!installed) continue;
                    if (installed.callback == null) context.pause = true;
                    else result = installed.callback(Object.freeze({
                        ...stopEvent(event), thread,
                        pause() { check(); context.pause = true; },
                        continue() { check(); context.pause = false; },
                    }));
                } else if (event.breakpointId !== undefined) {
                    const installed = pointCallbacks.get(event.breakpointId);
                    if (!installed) { matchedPoint = true; context.pause = true; continue; }
                    const hit = {
                        thread, breakpoint:installed.point, hitCount:event.hitCount,
                        pause() { check(); context.pause = true; },
                        continue() { check(); context.pause = false; },
                        preventOtherBreakpointOnThisThread() { check(); host.preventOtherStops(tid); },
                    };
                    if (event.length != null) {
                        hit.length = event.length;
                        if (event.before != null) hit.before = immediateWatch(event.length, event.before);
                        if (event.after != null) hit.after = immediateWatch(event.length, event.after);
                        if (event.access != null) hit.access = event.access;
                    }
                    Object.freeze(hit);
                    if (installed.condition && installed.condition(hit) !== true) {
                        skippedPoint = true;
                    } else {
                        matchedPoint = true;
                        const callback = installed.point.callback;
                        if (callback == null) context.pause = true;
                        else result = callback(hit);
                    }
                } else {
                    context.signal = true;
                    const callback = signals.get(event.signalNumber);
                    if (!callback) continue;
                    result = callback(Object.freeze({
                        thread, signalNumber:event.signalNumber, signalName:event.signalName,
                        faultAddress:event.faultAddress,
                        passToTarget(value) {
                            check();
                            if (typeof value !== "boolean") throw new TypeError("expected a boolean signal decision");
                            context.pass = value;
                        },
                        removeThisHandler() {
                            if (signals.get(event.signalNumber) === callback) dbg.onSignal(event.signalNumber, null);
                        },
                    }));
                }
            } finally {
                jsState.callbackTid = previousTid;
                jsState.callbackContext = previousContext;
            }
            await result;
        }
    } catch (error) {
        if (jsState.targetGeneration() === generation) reportError(error);
    } finally {
        if (context.active) {
            context.active = false;
            if (skippedPoint && !matchedPoint && !context.signal) context.pause ??= false;
            host.callbackDone({generation,tid,token,pause:context.pause ?? undefined,pass:context.pass});
        }
    }
}

export { annotationAt, captureSnapshot, create_dbg, create_processIo, dispatch, frame, stopEvent, storageAddress };
