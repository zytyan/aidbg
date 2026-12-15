// @ts-check
import { abortSignals, host, timers } from "aidbg:runtime/index";

function reportError(error, kind = "callback_error") {
    host.reportError({kind, message:error instanceof Error && error.name === "Error" ? error.message : String(error),
        stack:typeof error?.stack === "string" ? error.stack : undefined});
}

function setTimeout(callback, ms = 0) {
    if (typeof callback !== "function") throw new TypeError("expected a timer callback");
    if (!Number.isFinite(ms) || ms < 0 || ms > 86400000) throw new RangeError("invalid timer duration");
    const id = host.setTimer(Math.ceil(ms));
    timers.set(id,{callback});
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
    host.requireRunning();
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

export { clearTimeout, queueMicrotask, reportError, setTimeout, sleep };
