# QuickJS patches for aidbg

This directory contains the build inputs of the MIT-licensed rquickjs-sys
0.12.2 crate (DelSkayn/rquickjs commit 635f9322ccc875e3f9851e7f75ec538cf3274fd5,
sys directory), including QuickJS-NG 0.15.1. Cargo uses the local copy to keep
offline and cross builds reproducible. No host tools are run to fetch or patch
sources during the build.

Compare quickjs/quickjs.c, quickjs/quickjs.h, build.rs and src/lib.rs with the published
crate when updating. The runtime carries a host-owned 64-bit ID. Promise
reactions capture it on registration, jobs restore it on every exit, and
finalization runs unbound. Async generators reject a different caller ID before
advancing. ID zero is unbound. The host must validate ownership and lifetime.

JSON.stringify writes remaining bigint primitives as quoted decimal strings
after toJSON, the replacer and unboxing. JS_SetJSONBigIntObserver installs a
private observer for successful conversions. QuickJS skips repeated calls
from the same source file. The server deduplicates feedback by script ID
across interleaved callbacks.
