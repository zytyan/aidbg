// Linux ABIs from the vendored Keystone header.
use std::ffi::{c_char, c_int, c_void};

pub(super) type Handle = *mut c_void;

unsafe extern "C" {
    pub(super) fn ks_open(arch: c_int, mode: c_int, engine: *mut Handle) -> c_int;
    pub(super) fn ks_close(engine: Handle) -> c_int;
    pub(super) fn ks_asm(
        engine: Handle,
        source: *const c_char,
        address: u64,
        bytes: *mut *mut u8,
        size: *mut usize,
        statements: *mut usize,
    ) -> c_int;
    pub(super) fn ks_free(bytes: *mut u8);
    pub(super) fn ks_errno(engine: Handle) -> c_int;
    pub(super) fn ks_strerror(code: c_int) -> *const c_char;
}
