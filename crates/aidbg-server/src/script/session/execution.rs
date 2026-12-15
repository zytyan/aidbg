use rquickjs::qjs;
use serde_json::Value;
use std::{
    cell::Cell,
    ffi::CStr,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const LIVE_SLICE: Duration = Duration::from_secs(2);
const CORE_SLICE: Duration = Duration::from_secs(180);

#[derive(Clone, Copy)]
pub(super) struct Interrupt {
    pub(super) script_id: Option<u64>,
    code: &'static str,
    phase: &'static str,
    elapsed: Duration,
    limit: Duration,
    bytes_read: u64,
}

impl Interrupt {
    pub(super) fn diagnostic(self) -> Value {
        serde_json::to_value(BudgetReport {
            code: self.code,
            phase: self.phase,
            elapsed_ms: self.elapsed.as_millis(),
            limit_ms: self.limit.as_millis(),
            bytes_read: self.bytes_read,
        })
        .expect("serializable BudgetReport")
    }
}

pub(super) struct Execution {
    holding: std::sync::Arc<AtomicBool>,
    pub(super) pause_deadline: Cell<Option<Instant>>,
    start: Cell<Instant>,
    limit: Cell<Duration>,
    bytes_read: Cell<u64>,
    interrupt: Cell<Option<Interrupt>>,
    phase: Cell<&'static str>,
}

impl Execution {
    pub(super) fn set_pause_deadline(&self, deadline: Option<Instant>) {
        self.pause_deadline.set(deadline);
        self.holding.store(deadline.is_some(), Ordering::Release);
    }

    pub(super) fn new(holding: std::sync::Arc<AtomicBool>) -> Self {
        Self {
            holding,
            start: Cell::new(Instant::now()),
            pause_deadline: Cell::new(None),
            limit: Cell::new(LIVE_SLICE),
            bytes_read: Cell::new(0),
            interrupt: Cell::new(None),
            phase: Cell::new("callback"),
        }
    }

    pub(super) fn begin(&self, core: bool, phase: &'static str) {
        self.start.set(Instant::now());
        self.limit.set(if core { CORE_SLICE } else { LIVE_SLICE });
        self.bytes_read.set(0);
        self.interrupt.set(None);
        self.phase.set(phase);
    }

    // The QuickJS context must be valid on the current thread.
    pub(super) unsafe fn interrupted(
        &self,
        cancelled: &AtomicBool,
        ctx: *mut qjs::JSContext,
    ) -> bool {
        if self.interrupt.get().is_some() {
            return true;
        }
        let elapsed = self.start.get().elapsed();
        let limit = self.limit.get();
        let code = if cancelled.load(Ordering::Relaxed) {
            "SCRIPT_CANCELLED"
        } else if self.pause_deadline.get().is_some_and(|until| Instant::now() >= until) {
            "PAUSE_TIMEOUT"
        } else if elapsed >= limit {
            "SCRIPT_EXECUTION_LIMIT"
        } else {
            return false;
        };
        let phase = self.phase.get();
        let script_id = if phase == "top_level" {
            None
        } else {
            unsafe { script_origin(ctx) }
        };
        self.interrupt.set(Some(Interrupt {
            script_id,
            code,
            phase,
            elapsed,
            limit: if code == "PAUSE_TIMEOUT" { super::target::DEADLINE } else { limit },
            bytes_read: self.bytes_read.get(),
        }));
        true
    }

    pub(super) fn failure(&self) -> Option<Interrupt> {
        self.interrupt.get()
    }

    pub(super) fn read(&self, bytes: u64) {
        self.bytes_read
            .set(self.bytes_read.get().saturating_add(bytes));
    }
}

unsafe fn script_origin(ctx: *mut qjs::JSContext) -> Option<u64> {
    // Read the active bytecode filenames while the stack exists. QuickJS may
    // unwind an interrupted async job without rejecting its module promise.
    let mut origin = None;
    for depth in 0..32 {
        let atom = unsafe { qjs::JS_GetScriptOrModuleName(ctx, depth) };
        if atom == qjs::__JS_ATOM_NULL as qjs::JSAtom {
            continue;
        }
        let name = unsafe { qjs::JS_AtomToCStringLen(ctx, std::ptr::null_mut(), atom) };
        if !name.is_null() {
            if let Some(id) = unsafe { CStr::from_ptr(name) }
                .to_str()
                .ok()
                .and_then(|name| name.strip_prefix("script-"))
                .and_then(|name| name.strip_suffix(".js"))
                .and_then(|id| id.parse().ok())
            {
                origin = Some(id);
            }
            unsafe { qjs::JS_FreeCString(ctx, name) };
        }
        unsafe { qjs::JS_FreeAtom(ctx, atom) };
    }
    origin
}

#[derive(serde::Serialize)]
struct BudgetReport<'a> {
    code: &'a str,
    phase: &'a str,
    elapsed_ms: u128,
    limit_ms: u128,
    bytes_read: u64,
}
