#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(clippy::unreadable_literal)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::uninlined_format_args)]
#![no_std]

use ::core::ptr;

/// Common error message for converting between C `size_t` and Rust `usize`;
pub const SIZE_T_ERROR: &str =
    "conversion between C type 'size_t' and Rust type 'usize' overflowed.";

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

#[cfg(not(feature = "bindgen"))]
include!(concat!("bindings/", bindings_env!("TARGET"), ".rs"));

#[cfg(target_pointer_width = "64")]
include!("inlines/ptr_64.rs");

#[cfg(target_pointer_width = "32")]
include!("inlines/ptr_32_nan_boxing.rs");

include!("inlines/common.rs");

// aidbg additions to the pinned QuickJS ABI.
#[cfg(not(feature = "bindgen"))]
extern "C" {
    pub fn JS_SetJSONBigIntObserver(ctx: *mut JSContext, observer: JSValue);
    pub fn JS_SwapJobOrigin(rt: *mut JSRuntime, origin: u64) -> u64;
    pub fn JS_PendingJobOrigin(rt: *mut JSRuntime) -> u64;
    pub fn JS_GetAsyncContextID(rt: *mut JSRuntime) -> u64;
    pub fn JS_CallWithAsyncContextID(ctx: *mut JSContext, id: u64,
        func: JSValue, this_val: JSValue, argc: core::ffi::c_int, argv: *mut JSValue) -> JSValue;
}
