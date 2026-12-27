function benchEval(tid, src, args = {}) {
    const values = Object.create(null);
    for (const key of Object.keys(args)) {
        const value = Object.getOwnPropertyDescriptor(args, key).value;
        if (typeof value !== "bigint" && !Number.isSafeInteger(value)) throw Error("C_ARG_VALUE");
        const word = BigInt(value);
        if (word < -9223372036854775808n || word > 18446744073709551615n) throw Error("C_ARG_VALUE");
        // As in runtime/index.js, avoid QuickJS asUintN at an exact limb width.
        values[key] = word < 0n ? word + (1n << 64n) : word;
    }
    return host.benchEval([tid, src, values]);
}
