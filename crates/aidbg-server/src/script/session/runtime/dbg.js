// @ts-check
/** @import { AddressSymbol, BreakpointOptions, ControlledThread, Debugger, ModuleAddressMatch, SymbolMatch, Thread } from "aidbg:contract" */
import { localValue } from "aidbg:runtime/value";
import { batch, evaluate } from "aidbg:runtime/expressions";
import { valueStore, waitCall, waitingInCall, action, checkedWord, lookupSymbol, annotations, checkedAddress, dbg, encodeRegister, eventWaiters, hostErrors, inputs, instructionCount, integer, jsState, memory, outputWaiters, parse, pointCallbacks, processIo, protection, host, selection, signals, stringify, word, symbol, syscallCatches, timers } from "aidbg:runtime/index";
import { dwarfRows, dwarfType, immediateWatch } from "aidbg:runtime/dwarf_types";
import { describeHandle, describeThreadList, fromUtf8, jsonText, nativeDisassembly } from "aidbg:runtime/bridge";
import { checkedFallback } from "aidbg:runtime/format";
import { clearTimeout, createCompletion, reportError, setTimeout } from "aidbg:runtime/timers";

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
    const generation = jsState.addressGeneration();
    const result = await jsState.backgroundSymbols(id);
    if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
    return snapshot(result);
}

let queuedLookups = 0;
export async function queueLookup(lookup) {
    if (queuedLookups >= 1024) throw new RangeError("Too many queued debugger queries. Await the current batch first.");
    const generation = jsState.addressGeneration();
    const verify = () => {
        if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
    };
    // Keep at most one queued native lookup per session, including callers
    // using Promise.all. Waiting callers remain ordinary QuickJS promises.
    ++queuedLookups;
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
    } finally {
        --queuedLookups;
    }
}

async function queryInBackground(operation, input) {
    return (await queueLookup(() => jsState.backgroundLookup({method:operation,input}))) ?? null;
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
    return Object.freeze(row);
}

function waitEvent(args) {
    const id = host.eventWait({...args, scriptStack: new Error().stack});
    return new Promise((resolve, reject) => eventWaiters.set(id, {resolve, reject}));
}

function ask(payload, timeoutMs, tid, context) {
    if (payload == null || typeof payload !== "object") throw new TypeError("ask requires a JSON object or array");
    if (timeoutMs !== undefined && (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 86400000)) {
        throw new RangeError("invalid timeoutMs");
    }
    const handler = host.ask({payload:parse(jsonText(payload)), timeoutMs, tid, pause:context?.id, scriptStack: new Error().stack});
    if (context) context.input = handler;
    return new Promise((resolve, reject) => inputs.set(handler,{resolve,reject}));
}

function scope(tid) {
    if (tid === undefined || tid === "all") return undefined;
    if (!Number.isSafeInteger(tid) || tid <= 0 || tid > 0x7fffffff) throw new RangeError("invalid thread ID");
    return tid;
}

const warning = "I understand this thread will remain paused while I think";
const activeScopes = new Set();

// IDs live on QuickJS continuations, never on a global "last stopped" thread.
// Keep the actual thread handle private, and revoke it after *each* callback.
const boundThreads = new Map();
function currentThread(tid = undefined) {
    const key = host.contextId();
    if (!key) return undefined;
    const binding = boundThreads.get(key);
    if (!binding) throw new Error("The callback no longer controls this stop");
    const {threads, tids} = binding;
    if (!tids) return threads;
    const selected = tid ?? host.selectedInContext(null);
    const index = tids.indexOf(selected);
    return index < 0 ? undefined : threads[index];
}
function enter(context, threads, owner, tids = undefined) {
    const key = host.openContext({tid:tids ? tids[0] : threads.tid, ...owner});
    context.binding = key;
    boundThreads.set(key, {threads, tids});
    return key;
}
function leave(context) {
    if (context.binding === undefined) return;
    const key = context.binding;
    context.binding = undefined;
    boundThreads.delete(key);
    host.closeContext(key);
}

const threadStates = new WeakMap();
// Never pass the private callback state to a script-supplied .bind().
const bindMethod = Function.prototype.call.bind(Function.prototype.bind);
export function untilLocations(thread, locations) {
    return threadStates.get(thread).step({mode:"untilLine",locations});
}
const pendingSteps = new Map();
let nextStep = 0;
function startStep(context, tid, fields) {
    const id = ++nextStep;
    host.step([id, {...fields, tid}]);
    return new Promise((resolve, reject) => pendingSteps.set(id, {context, resolve, reject}));
}
function stepResult(id, issue) {
    const step = pendingSteps.get(id);
    if (!step) return;
    pendingSteps.delete(id);
    if (issue) step.reject(new Error(issue));
    else step.resolve();
}

function discardSteps(context) {
    for (const [id, step] of pendingSteps) {
        if (step.context === context) stepResult(id, "callback ended before step completed");
    }
}

function expirePause() {
    for (const context of activeScopes) {
        if (waitingInCall(context.binding) || context.input && inputs.has(context.input)) continue;
        context.active = false;
        leave(context);
        activeScopes.delete(context);
        discardSteps(context);
        context.reject(new Error("PAUSE_TIMEOUT: move waits and expensive work outside the callback"));
    }
}

function lifetime(context) {
    activeScopes.add(context);
    return new Promise((_, reject) => { context.reject = reject; });
}

async function scopedPause(tids, single, callback) {
    if (typeof callback !== "function") throw new TypeError("expected a pause callback");
    if (tids !== undefined && (!Array.isArray(tids) || !tids.length ||
        tids.some(tid => !Number.isSafeInteger(tid) || tid <= 0 || tid > 0x7fffffff))) {
        throw new TypeError("expected a nonempty array of numeric thread IDs");
    }
    const {id, tids:stopped, identities} = host.beginPause({tids, single});
    const context = {id, single, active:true};
    try {
        if (!single) action(tids ? "pauseSome" : "pauseAll", undefined, undefined, String(stopped.length));
        const expired = lifetime(context);
        const generation = jsState.targetGeneration();
        const argument = single
            ? threadHandle(stopped[0], generation, identities[0], context)
            : pausedThreads(stopped, identities, generation, context);
        const key = enter(context, argument, {pause:id}, single ? undefined : stopped);
        const value = host.runInContext(key, () => callback(argument));
        if (value == null || !["object","function"].includes(typeof value)) return value;
        return await Promise.race([value, expired]);
    } finally {
        leave(context);
        activeScopes.delete(context);
        discardSteps(context);
        if (context.active) {
            context.active = false;
            if (context.input) {
                const wait = inputs.get(context.input);
                inputs.delete(context.input);
                wait?.reject(new Error("pause callback ended before input"));
            }
            host.endPause(id);
        }
    }
}

// Capture identities at acquisition, even for indices first accessed after
// resume. A recycled TID must never become a member of an old snapshot.
function pausedThreads(tids, identities, generation, callback) {
    const list = [];
    for (let i = 0; i < tids.length; ++i) {
        let thread;
        Object.defineProperty(list, i, {enumerable:true, get() {
            return thread ??= threadHandle(tids[i], generation, identities[i], callback);
        }});
    }
    describeThreadList(list, tids);
    return Object.freeze(list);
}

class ThreadState {
    constructor(tid, generation, identity, callback) {
        this.tid = tid;
        this.generation = generation;
        this.identity = identity;
        this.callback = callback;
    }
    sameThread(lookup) {
        if (this.generation !== jsState.targetGeneration() || this.identity === undefined) return false;
        try { return lookup(this.tid) === this.identity; }
        catch (_) { return false; }
    }
    status() {
        return this.sameThread(host.identity) ? jsState.inspect.threadStatus(this.tid) : "Unexists";
    }
    checkControl() {
        if (this.callback && !this.callback.active) throw new Error("the callback no longer controls this stop");
    }
    check() {
        this.checkControl();
        if (!this.sameThread(host.checkedIdentity)) throw new Error("thread no longer exists");
    }
    async stackRows(read, convert) {
        const sample = () => { this.check(); return read(); };
        // Don't wait behind unrelated offline symbol work during a stop.
        const space = jsState.addressGeneration();
        const rows = host.contextId() ? await sample() : await queueLookup(sample);
        if (space !== jsState.addressGeneration()) throw new Error("debugger target changed");
        this.check();
        return rows.map(convert);
    }
    async backtrace(limit) {
        const count = Number.isSafeInteger(limit) && limit >= 0 ? Math.min(limit, 1024) : 64;
        return Object.freeze(await this.stackRows(() => jsState.inspect.frames(this.tid, count), frame));
    }
    access(fn, fields = {}) {
        this.check();
        return fn({...fields, tid:this.tid});
    }
    control(fn, fields) {
        const result = this.access(fn, fields);
        if (fn === host.allocate || fn === host.free || fn === host.protect)
            action(fn === host.allocate ? "allocate" : fn === host.free ? "free" : "protect", this.tid);
        return result;
    }
    checkBinding() {
        this.check();
        if (this.callback.binding !== host.contextId()) throw new Error("Thread belongs to another callback");
    }
    step(fields) {
        this.checkBinding();
        return startStep(this.callback, this.tid, fields);
    }
}

const threadMethods = {
    existsNow() { return this.status() !== "Unexists"; },
    async readRegisters() { await Promise.resolve(); this.check(); return Object.freeze(host.registers(this.tid, false)); },
    async readFullRegisters() { await Promise.resolve(); this.check(); return Object.freeze(host.registers(this.tid, true)); },
    async function(name) {
        if (typeof name !== "string" || !name) throw new TypeError("expected a function name");
        const revision = jsState.typeRevision();
        const validate = () => {
            this.check();
            if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
        };
        const submit = () => { validate(); return host.targetFunction(name); };
        const result = host.contextId() ? await submit() : await queueLookup(submit);
        validate();
        const fn = dwarfType(result).at(result.address, this.tid);
        valueStore(fn).validateThread = validate;
        return fn;
    },
    async localVar(name, {frame = 0} = {}) {
        if (typeof name !== "string" || !name) throw new TypeError("expected a local variable name");
        if (!Number.isInteger(frame) || frame < 0 || frame >= 1024) throw new RangeError("localVar frame must be in 0..1023");
        const revision = jsState.typeRevision();
        const submit = () => {
            this.check();
            if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
            return host.localVar({tid:this.tid, name, frame});
        };
        const result = host.contextId() ? await submit() : await queueLookup(submit);
        if (revision !== jsState.typeRevision()) throw new Error("target or debug information changed");
        return localValue(dwarfType(result), result.bytes, this.tid);
    },
    async eval(expr, options) {
        const stack = new Error().stack;
        await Promise.resolve();
        this.check();
        return evaluate(this.tid, expr, options, false, stack);
    },
    async evalAllowTargetCalls(expr, options) {
        const stack = new Error().stack;
        await Promise.resolve();
        this.check();
        return evaluate(this.tid, expr, options, true, stack);
    },
    backtrace(limit) { return this.backtrace(limit); },
    locals() { return this.stackRows(() => host.locals(this.tid), variable); },
    async waitThreadExit(timeoutMs) {
        this.checkControl();
        return waitEvent({kind:"thread_exit",tid:this.tid,timeoutMs});
    },
    pendingSignal() {
        this.check();
        const pending = host.pendingSignal(this.tid);
        if (pending == null) return undefined;
        const [sequence, signalNumber, signalName] = pending;
        // The engine validates the exact stop, including across independent handles.
        const decide = decision => {
            this.access(host.decideSignal, {generation:this.generation, sequence, decision});
            action(decision, this.tid);
        };
        return Object.freeze({
            signalNumber, signalName,
            deliverAndResume() { decide("deliverAndResume"); },
            discardAndStayPaused() { decide("discardAndStayPaused"); },
            discardAndResume() { decide("discardAndResume"); },
        });
    },
    deliverSignalAndResume() { this.access(host.decideSignal, {generation:this.generation, decision:"deliverAndResume"}); action("deliverAndResume",this.tid); },
    discardSignalAndStayPaused() { this.access(host.decideSignal, {generation:this.generation, decision:"discardAndStayPaused"}); action("discardAndStayPaused",this.tid); },
    discardSignalAndResume() { this.access(host.decideSignal, {generation:this.generation, decision:"discardAndResume"}); action("discardAndResume",this.tid); },
    async injectSyscall(id, ...args) {
        this.access(host.syscall, {number:checkedWord(id), args:args.map(v=>BigInt.asUintN(64,BigInt(v)))});
        const result = await waitCall();
        action("syscall",this.tid,undefined,String(id));
        return result;
    },
    async withPauseThis(fn) {
        this.check();
        return scopedPause([this.tid], true, fn);
    },
};

// Share implementations but keep extracted methods (const {eval} = t)
// bound to their original handle. Only methods actually read need a binding.
// Keep bindings off ThreadState. A bound method holds its state alive and
// storing it there would require cycle collection for each short-lived handle.
const threadBindings = new WeakMap();
function bindingsFor(thread) {
    let cache = threadBindings.get(thread);
    if (!cache) {
        cache = Object.create(null);
        threadBindings.set(thread, cache);
    }
    return cache;
}

function threadPrototype(parent, methods, properties = {}) {
    const proto = Object.create(parent, properties);
    for (const [name, method] of Object.entries(methods)) {
        Object.defineProperty(proto, name, {get() {
            const state = threadStates.get(this);
            if (!state || !proto.isPrototypeOf(this)) throw new TypeError("invalid thread handle");
            return bindingsFor(this)[name] ??= bindMethod(method, state);
        }});
    }
    return Object.freeze(proto);
}

const threadProto = threadPrototype(Object.prototype, threadMethods, {
    tid:{get() { const state = threadStates.get(this); state.check(); return state.tid; }},
    status:{get() { return threadStates.get(this).status(); }},
});

async function threadGdb(command, vars) {
    this.checkBinding();
    return batch({command,tid:this.tid,generation:this.generation,id:0,stack:new Error().stack},vars);
}
const controlledProto = threadPrototype(threadProto, {
    async writeRegisters(values) {
        const encoded = Object.fromEntries(Object.entries(values).map(([k,v]) => [k,encodeRegister(v)]));
        this.checkBinding();
        host.writeRegisters(this.tid, encoded);
        action("registers", this.tid);
    },
    async stepi(count) { return this.step({mode:"step", count}); },
    async nexti(count, fallback = selection().fallback) {
        return this.step({mode:"next", count, scratchpad:checkedFallback(fallback) === "scratchpad"});
    },
    async runToBranch(count) { return this.step({mode:"branch", count}); },
    async runToCall(count) { return this.step({mode:"call", count, follow:false}); },
    async runToAndEnterCall(count) { return this.step({mode:"call", count, follow:true}); },
    async finish() { return this.step({mode:"finish"}); },
    async step(count) { return this.step({mode:"stepLine",count}); },
    async next(count) { return this.step({mode:"nextLine",count}); },
    async until(site) {
        this.check();
        if (typeof site === "number") {
            const file = (await this.backtrace(1))[0]?.file;
            if (!file) throw new Error("No current source file. Use t.until(\"main.c:42\").");
            if (!Number.isSafeInteger(site) || site < 1) throw new TypeError("Expected a positive source line.");
            site = `${file}:${site}`;
        }
        if (typeof site === "bigint") throw new TypeError("Use t.runToAddress(address) for an instruction address.");
        const locations = site === undefined ? [] : typeof site === "string" && host.lineLocations(site);
        if (!locations) throw new TypeError('Use t.until(42) or t.until("main.c:42").');
        return this.step({mode:"untilLine", locations});
    },
    async runToAddress(at) { return this.step({mode:"until", at:checkedWord(at)}); },
    async allocate(size, prot = "rw") { return this.control(host.allocate, {size, prot:protection(prot)}); },
    async free(address, size) { this.control(host.free, {address:checkedWord(address), size}); },
    async protect(address, size, prot) { this.control(host.protect, {address:checkedWord(address), size, prot:protection(prot)}); },
}, {
    fmt:{get() {
        const state = threadStates.get(this);
        if (!state?.callback) throw new TypeError("expected a controlled thread");
        return bindingsFor(this).fmt ??= Object.freeze({gdb:bindMethod(threadGdb, state)});
    }},
});

const singleProto = threadPrototype(controlledProto, {
    async dangerHoldThreadAndAsk(ack, payload, timeoutMs) {
        this.check();
        if (ack !== warning) throw new Error("dangerHoldThreadAndAsk requires the exact warning: " + warning);
        const pending = ask(payload, timeoutMs, this.tid, this.callback);
        action("holdAsk",this.tid);
        return pending;
    },
});

function threadHandle(tid, generation, identity, callback) {
    const thread = Object.create(callback?.single ? singleProto : callback ? controlledProto : threadProto);
    threadStates.set(thread, new ThreadState(tid, generation, identity, callback));
    describeHandle(thread, {tid});
    return Object.freeze(thread);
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
    let identity;
    try { identity = host.identity(tid); } catch (_) {}
    return threadHandle(tid, jsState.targetGeneration(), identity, controlled ? callback : undefined);
}

/** @param {Iterable<number>} [ids] */
function forgetPoints(ids = pointCallbacks.keys()) {
    for (const id of ids) {
        const installed = pointCallbacks.get(id);
        pointCallbacks.delete(id);
        installed?.once?.settle(false);
    }
}

// Keep the outcome, not a rejected Promise. It is valid to install a probe
// without waiting, or to start waiting after its callback has already run.
function oneShot(remove, generation) {
    const done = createCompletion();
    let outcome;
    return {
        settle(result) {
            if (outcome !== undefined || generation !== jsState.targetGeneration()) return;
            outcome = result;
            done.complete();
        },
        async waitHit(timeoutMs) {
            try {
                if (!await done.wait(timeoutMs)) return false;
            } finally {
                if (outcome === undefined) remove();
            }
            if (outcome === true || outcome === false) return outcome;
            throw outcome.error;
        },
    };
}

/**
 * @param {BreakpointOptions & {module?:string}} [options]
 */
function install(type, at, callback, options = {}, once = false) {
    if ((once || callback != null) && typeof callback !== "function") throw new TypeError("expected breakpoint callback");
    if ("condition" in Object(options)) throw new TypeError("Filter hits inside the breakpoint callback with if (...) return.");
    const targetOptions = {...options, temporary:once};
    const generation = jsState.targetGeneration();
    const id = host.pointId();
    const pending = type === "pending";
    const sites = (type === "software_breakpoint" || type === "hardware_breakpoint") && typeof at === "string" && at.includes(":")
        ? host.lineLocations(at) : undefined;
    if (sites) host.addGroup({...targetOptions,id,kind:type,at:sites[0]},sites);
    const address = sites ? sites[0] : pending
        ? host.addPendingPoint({...targetOptions, id, name:at})
        : host.addPoint({...targetOptions, id, kind:type, at:checkedAddress(at)});
    const change = (remove,enable = false) => {
        if (remove && pointCallbacks.get(id)?.point !== point) return;
        if (generation !== jsState.targetGeneration()) throw new Error("breakpoint no longer exists");
        host.point({id, remove, enable});
        action(remove ? "removed" : enable ? "enabled" : "disabled",targetOptions.tid,id);
        if (remove) forgetPoints([id]);
    };
    const selected = targetOptions.tid === undefined ? undefined : makeThread(targetOptions.tid);
    const waiter = once ? oneShot(() => change(true), generation) : undefined;
    const point = Object.freeze(describeHandle({
        ...(waiter ? {waitHit:waiter.waitHit} : {}),
        id, type:pending ? "software_breakpoint" : type,
        get address() {
            if (sites?.length > 1) throw new Error("Multiple breakpoint locations. Use hit.address or bp.listLocationsNow().");
            if (!pending) return address;
            if (generation !== jsState.targetGeneration()) return null;
            const bound = host.pendingPointAddress(id);
            return bound ?? null;
        },
        listLocationsNow() {
            if (generation !== jsState.targetGeneration() || !pointCallbacks.has(id)) return Object.freeze([]);
            if (sites) return Object.freeze([...sites]);
            const at = point.address;
            return Object.freeze(at == null ? [] : [at]);
        },
        listMatchingThreadIdsNow() {
            if (generation !== jsState.targetGeneration() || !pointCallbacks.has(id)) return Object.freeze([]);
            if (selected) return Object.freeze(selected.existsNow() ? [targetOptions.tid] : []);
            // Exited threads can remain in the trace table until the next waitpid poll.
            return Object.freeze(jsState.inspect.threads().filter(tid => jsState.inspect.threadStatus(tid) !== "Unexists"));
        },
        get callback() { return callback; },
        set callback(value) {
            if (typeof value !== "function") throw new TypeError("expected breakpoint callback");
            callback = value;
        },
        disable() { change(false); },
        enable() { change(false,true); },
        remove() { change(true); },
    }, {id, type, once, ...(pending || sites ? {} : {address:word(address)})}));
    pointCallbacks.set(id, {point, pending, once:waiter});
    action(once ? "once" : pending ? "pending" : "probe",targetOptions.tid,id,type);
    return point;
}

function installOnce(type, at, callback, options) {
    const point = install(type, at, callback, options, true);
    return /** @type {typeof point & import("aidbg:contract").OnceWait} */ (point);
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

/** @returns {import("aidbg:contract").Process} */
function create_processIo() {
    return Object.freeze({
        /** @param {{pid?: number, timeoutMs?: number}} [options] */
        async waitOutput(options = {}) {
            host.requireRunning();
            if (!options || typeof options !== "object" || Array.isArray(options) ||
                Object.keys(options).some(key => key !== "pid" && key !== "timeoutMs"))
                throw new TypeError("Use await dbg.process.waitOutput({timeoutMs:1000}) with an optional pid.");
            const {pid: requested = dbg.pid, timeoutMs = 180000} = options;
            const pid = integer(requested, "invalid process ID");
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
                        const result = host.waitOutput(pid);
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
        stdin:Object.freeze({
            write:data => host.stdio({operation:"write",data}),
            close:() => {host.stdio({operation:"close"});},
        }),
        stdout:Object.freeze({read:() => host.stdio({operation:"stdout"})}),
        stderr:Object.freeze({read:() => host.stdio({operation:"stderr"})}),
        combinedOutErr:Object.freeze({read:() => host.stdio({operation:"combined"})}),
    });
}

async function findSymbol(name) {
    if (typeof name !== "string") throw new TypeError("expected a symbol name");
    const row = await queryInBackground("symbol", name);
    if (row === null) return null;
    const found = symbol(row);
    const rule = annotationAt(found.address);
    return rule ? Object.freeze({...found,annotation:rule.location}) : found;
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
        selection:() => { const {tid,index}=selection(); return {tid:tid ?? dbg.pid,index}; },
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
        findThread(tid) {
            const thread = makeThread(tid);
            return thread.existsNow() ? thread : undefined;
        },
        threads:() => Object.freeze(jsState.inspect.threads().map(tid => makeThread(tid))),
        mappings:() => Object.freeze(host.mappings().map(mapping)),
        async snapshot(options) {
            const request = typeof options === "object" ? options : {tid:options};
            const generation = jsState.addressGeneration();
            if (request?.dangerResolveSymbolsWhilePaused) action("symbols",request.tid);
            const capture = () => {
                if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
                const raw = host.snapshot(request);
                if (raw.symbolStatus !== "deferred") return snapshot(raw);
                return resolveInBackground(raw.snapshotId);
            };
            if (!host.contextId()) return queueLookup(capture);
            await Promise.resolve();
            return capture();
        },
        snapshotSymbols:id => host.contextId() ? resolveInBackground(id) : queueLookup(() => resolveInBackground(id)),
        async backtraceAll() {
            const {threads, incomplete} = await dbg.snapshot();
            return Object.freeze({threads, incomplete});
        },
        async withPauseAll(callback) { return scopedPause(undefined, false, callback); },
        async withPauseSome(tids, callback) {
            if (!Array.isArray(tids)) throw new TypeError("withPauseSome requires an array of thread IDs");
            return scopedPause(tids, false, callback);
        },
        async waitExit(timeoutMs) { return waitEvent({kind:"process_exit",timeoutMs}); },
        async ask(payload, timeoutMs) { return ask(payload,timeoutMs); },
        async detach() { host.detach({scriptStack: new Error().stack}); },
        setForkPolicy(mode) { host.setForkPolicy(mode); },
        scriptHeap() { return jsState.heapInfo(); },
        setScriptHeapLimit(bytes) { return jsState.heapInfo(integer(bytes, "invalid script heap limit")); },
        attachBtf(file) { return host.attachBtf(file); },
        loadDwarfTypes(file) {
            const generation = jsState.addressGeneration();
            if (typeof file !== "string" || !file) throw new TypeError("expected a DWARF file path");
            const cache = new Map();
            return Object.freeze({async fromDwarf(name) {
                if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
                if (!cache.has(name)) {
                    const graph = await host.fileDwarfType(file,name);
                    if (generation !== jsState.addressGeneration()) throw new Error("debugger target changed");
                    // Keep file layouts out of target refinements and the global type cache.
                    cache.set(name,dwarfType({graph:{...graph,identity:undefined,buildId:undefined}}));
                }
                return cache.get(name);
            }});
        },
        async attachDwarf(file, position) {
            if (position !== undefined && typeof position !== "bigint" &&
                (!position || typeof position !== "object" || Array.isArray(position))) {
                throw new TypeError("expected an ELF load bias or a section address map");
            }
            const encoded = position === undefined ? undefined : typeof position === "bigint" ? checkedWord(position) :
                Object.fromEntries(Object.entries(position).map(([section,address]) => [section,checkedWord(address)]));
            await host.attachDwarf(file,encoded);
        },
        catchSyscall(tid, phase, callback) {
            const key = scope(tid) ?? "all";
            if (callback != null && typeof callback !== "function") throw new TypeError("expected a syscall callback");
            const catchId = jsState.nextSyscallCatch++;
            host.catchSyscall({tid:key, phase:phase ?? undefined, catchId});
            if (phase == null) syscallCatches.delete(key);
            else syscallCatches.set(key, {id:catchId, callback});
            action(phase == null ? "syscallOff" : "syscallOn",key === "all" ? undefined : key);
        },
        async kill(signal) { host.kill({signal, scriptStack: new Error().stack}); },
        async preloadDwarf() { host.preloadDwarf(); },
        async prepareScratchPad() { host.prepareScratchPad(); action("scratchpad"); },
        onSignal(signal, callback) {
            if (callback != null && typeof callback !== "function") throw new TypeError("expected signal callback");
            const n = host.signal(signal, callback == null);
            if (callback == null) signals.delete(n);
            else signals.set(n, callback);
            action(callback == null ? "signalOff" : "signalOn",undefined,undefined,String(n));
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
        findSymbol,
        async requireSymbol(name) {
            const found = await findSymbol(name);
            if (found === null) {
                throw new Error(`Symbol ${JSON.stringify(name)} not found. Use await dbg.findSymbol(name) for optional symbols or await fmt.symbols({pattern: name, all: true}) to list candidates.`);
            }
            return found;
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
        hardwareBreakpointOnce(at, callback, options) {
            return installOnce("hardware_breakpoint", at, callback, typeof options === "number" ? {tid: options} : options);
        },
        pendingBreakpointOnce(name, callback, options) { return installOnce("pending",name,callback,options); },
        softwareBreakpointOnce(at, callback, options) {
            return installOnce("software_breakpoint", at, callback, typeof options === "number" ? {tid: options} : options);
        },
        hardwareWatchpointOnce(at, callback, options) { return installOnce("hardware_watchpoint",at,callback,options); },
        disassemble(at, count) {
            return nativeDisassembly("read", checkedAddress(at), instructionCount(count));
        },
        async linkObjAt(path, address) { host.linkObjAt(path, checkedWord(address)); },
        async coredump(path, kind) {
            const generation = jsState.targetGeneration();
            await Promise.resolve();
            if (generation !== jsState.targetGeneration()) throw new Error("debugger target changed");
            await host.coredump({path, kind});
        },
        async *iterDwarfTypes(pattern) {
            if (!(pattern instanceof RegExp)) throw new TypeError("expected a regular expression");
            for await (const row of dwarfRows("*")) {
                pattern.lastIndex = 0;
                if (pattern.test(row.name)) yield dwarfType(row);
            }
        },
        async *getDwarfTypes(name) {
            for await (const row of dwarfRows(name,true)) yield dwarfType(row);
        },
    };
    return Object.freeze(api);
}

async function dispatch(tid, token, events) {
    const generation = jsState.targetGeneration();
    /** @type {{tid:number, token:typeof token, active:boolean, binding?:bigint, decision:string|undefined}} */
    const context = {tid,token,active:true,decision:undefined};
    const expired = lifetime(context);
    const thread = makeThread(tid, true, context);
    // One instruction can trigger several watchpoints. Claim all one-shot
    // handles before user code can inspect or remove a sibling from this stop.
    for (const event of events) {
        const installed = pointCallbacks.get(event.breakpointId);
        if (installed?.once) {
            event.claimed = installed;
            pointCallbacks.delete(event.breakpointId);
        }
    }
    const check = () => {
        if (!context.active || jsState.targetGeneration() !== generation) throw new Error("the callback no longer controls this stop");
    };
    try {
        for (const event of events) {
            if (!context.active || jsState.targetGeneration() !== generation) return;
            try {
                const invoke = fn => host.runInContext(enter(context,thread,{sequence:event.sequence}), fn);
                let result;
                if (event.kind === "syscall") {
                    const installed = [syscallCatches.get(tid), syscallCatches.get("all")]
                        .find(catchpoint => catchpoint?.id === event.catchId);
                    if (!installed) continue;
                    if (installed.callback != null) result = invoke(() => installed.callback(Object.freeze({
                        ...stopEvent(event), thread,
                    })));
                } else if (event.breakpointId !== undefined) {
                    const installed = event.claimed ?? pointCallbacks.get(event.breakpointId);
                    if (!installed) continue;
                    const hit = {
                        thread, address:event.address, breakpoint:installed.point,
                        preventOtherBreakpointOnThisThread() { check(); host.preventOtherStops(tid); },
                    };
                    if (event.length != null) {
                        hit.length = event.length;
                        if (event.before != null) hit.before = immediateWatch(event.length, event.before);
                        if (event.after != null) hit.after = immediateWatch(event.length, event.after);
                        if (event.access != null) hit.access = event.access;
                    }
                    Object.freeze(hit);
                    result = invoke(() => installed.point.callback?.(hit));
                } else {
                    const callback = signals.get(event.signalNumber);
                    if (!callback) continue;
                    let consumed;
                    const available = () => {
                        check();
                        if (context.binding !== host.contextId()) throw new Error("Signal belongs to another callback");
                        if (consumed !== undefined)
                            throw new Error("Signal decision already set to " + consumed + ". Only one decision is allowed per signal.");
                    };
                    result = invoke(() => callback(Object.freeze({
                        thread, signalNumber:event.signalNumber, signalName:event.signalName,
                        faultAddress:event.faultAddress,
                        setDecisionForCallbackEnd(decision) {
                            available();
                            if (!["deliverAndResume", "discardAndStayPaused", "discardAndResume"].includes(decision))
                                throw new TypeError("expected deliverAndResume, discardAndStayPaused or discardAndResume");
                            consumed = context.decision = decision;
                            action("decision",tid,undefined,decision);
                        },
                        discardSignal() {
                            available();
                            host.discardCallbackSignal(tid);
                            consumed = "discardSignal";
                            action(consumed,tid);
                        },
                        async deliverSignalAndStep() {
                            available();
                            const pending = startStep(context,tid,{mode:"deliver"});
                            consumed = "deliverSignalAndStep";
                            action(consumed,tid);
                            await pending;
                        },
                        removeThisHandler() {
                            if (signals.get(event.signalNumber) === callback) dbg.onSignal(event.signalNumber, null);
                        },
                    })));
                }
                if (result != null) await Promise.race([result, expired]);
                if (event.claimed) event.outcome = true;
            } catch (error) {
                if (event.claimed) event.outcome = {error};
                if (jsState.targetGeneration() === generation)
                    reportError(error,"callback_error",{tid,token,probe:event.breakpointId});
            } finally {
                leave(context);
            }
        }
    } finally {
        activeScopes.delete(context);
        discardSteps(context);
        if (context.active) {
            context.active = false;
            host.callbackDone({generation,tid,token,decision:context.decision});
        }
        for (const event of events) event.claimed?.once.settle(event.outcome ?? false);
    }
}

export { currentThread, annotationAt, create_dbg, create_processIo, dispatch, expirePause, forgetPoints, stepResult, frame, stopEvent, storageAddress };
