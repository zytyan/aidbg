// @ts-check
import { abortSignals, host, jsState, timers } from "aidbg:runtime/index";

/** @param {{tid:number, token:number, probe?:number}} [callback] */
function reportError(error, kind = "callback_error", callback = undefined) {
    host.reportError({callback, kind, message:error instanceof Error && error.name === "Error" ? error.message : String(error),
        stack:typeof error?.stack === "string" ? error.stack : undefined});
}

function setTimeout(callback, ms = 0) {
    if (typeof callback !== "function") throw new TypeError("expected a timer callback");
    if (!Number.isFinite(ms) || ms < 0 || ms > 86400000) throw new RangeError("invalid timer duration");
    // Timers are dispatched by Rust outside the JS job queue.
    const key = host.contextId();
    const id = host.setTimer(Math.ceil(ms), key);
    timers.set(id,{callback:key ? () => host.runInContext(key,callback) : callback});
    return id;
}

function clearTimeout(id) {
    timers.delete(id);
    host.clearTimer(id);
}

function queueMicrotask(callback) {
    if (typeof callback !== "function") throw new TypeError("expected a microtask callback");
    Promise.resolve().then(callback).catch(reportError);
}

function sleep(ms, signal) {
    host.waitDuringHit(host.contextId());
    const state = signal === undefined ? undefined : abortSignals.get(signal);
    if (signal !== undefined && !state) throw new TypeError("expected an AbortSignal");
    return new Promise((resolve,reject) => {
        if (state?.aborted) { reject(state.reason); return; }
        const abort = () => { clearTimeout(id); reject(state.reason); };
        const id = setTimeout(() => { state?.listeners.delete(abort); resolve(undefined); },ms);
        timers.get(id).cancel=() => {state?.listeners.delete(abort); reject(new Error("target changed"));};
        state?.listeners.add(abort);
    });
}

// Resolving a Promise inside a hit can run its waiter before callbackDone.
// Deliver notifications alongside timers, after the worker drains stop callbacks.
const ready = new Set();
function flushCompletions() {
    for (const finish of ready) finish();
}

/** @returns {import("aidbg:contract").Completion} */
function createCompletion() {
    const generation = jsState.targetGeneration();
    const waiters = new Set();
    let completedAt = Infinity;
    function checkTarget() {
        if (generation !== jsState.targetGeneration()) throw new Error("target changed");
    }
    return Object.freeze({
        complete() {
            checkTarget();
            if (completedAt !== Infinity) return;
            completedAt = host.monotonic();
            for (const finish of waiters) ready.add(finish);
        },
        wait(timeoutMs) {
            checkTarget();
            const defer = host.waitDuringHit(host.contextId());
            if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 86400000)
                throw new RangeError("invalid timeoutMs");
            const immediate = completedAt !== Infinity || timeoutMs === 0;
            const snapshot = completedAt !== Infinity;
            if (immediate && !defer) return Promise.resolve(snapshot);
            const deadline = host.monotonic() + timeoutMs;
            return new Promise((resolve, reject) => {
                const remove = () => {
                    ready.delete(finish);
                    waiters.delete(finish);
                };
                const finish = () => {
                    remove();
                    clearTimeout(timer);
                    resolve(immediate ? snapshot : completedAt <= deadline);
                };
                const timer = setTimeout(finish, timeoutMs);
                timers.get(timer).cancel = () => { remove(); reject(new Error("target changed")); };
                if (immediate) ready.add(finish);
                else waiters.add(finish);
            });
        },
    });
}

export { clearTimeout, createCompletion, flushCompletions, queueMicrotask, reportError, setTimeout, sleep };
