// @ts-check
// These intrinsics run after arbitrary user scripts. In particular a replacement
// Function.prototype.bind must never receive the private state.
const bind = Function.prototype.call.bind(Function.prototype.bind);
const inherits = Function.prototype.call.bind(Object.prototype.isPrototypeOf);
const seal = Object.preventExtensions;
const define = Object.defineProperties;
let native, outputProto;

export function installApi(api, proto) {
    native = api;
    outputProto = Object.freeze(proto);
}

export function outputState(id, generation) {
    return native.output(outputProto, id, generation);
}

export function threadState(proto, tid, generation, identity, callback) {
    return native.thread(proto, tid, generation, identity, callback);
}

export function stateOf(handle, proto) {
    if (!inherits(proto, handle)) throw new TypeError("invalid thread handle");
    return native.state(handle);
}

export function cachedGetter(proto, factory) {
    return function() {
        if (!inherits(proto, this)) throw new TypeError("invalid API handle");
        return native.cached(this, factory);
    };
}

export function methodGetter(proto, method) {
    return cachedGetter(proto, state => bind(method, state));
}

export function threadInstance(proto, state) {
    return seal(native.handle(proto, state, true));
}

// Keep own enumerable keys for Object.keys, destructuring and spread. The
// descriptors and getter functions are created once during module evaluation.
export function outputFactory(methods, shared = {}) {
    const proto = Object.freeze({});
    const properties = Object.create(null);
    for (const [name, method] of Object.entries(methods)) {
        properties[name] = Object.hasOwn(shared, name)
            ? {__proto__:null, enumerable:true, value:Object.freeze(method)}
            : {__proto__:null, enumerable:true, get:methodGetter(proto, method)};
    }
    return state => seal(define(native.handle(proto, state, false), properties));
}

export function previewThread(value) {
    const tid = native.threadId(value);
    if (tid !== undefined) return {tid};
}
