# QuickJS async context patch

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
