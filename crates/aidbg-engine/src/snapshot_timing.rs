//! Opt-in timing for the MCP snapshot worker. Nested phases are exclusive.
use serde_json::Value;
use std::{cell::RefCell, collections::BTreeMap, time::Instant};

struct Timing {
    baseline: bool,
    scope_baseline: bool,
    started: Instant,
    switched: Instant,
    phase: &'static str,
    phases: BTreeMap<&'static str, u64>,
    counts: BTreeMap<&'static str, u64>,
    details: Value,
}

thread_local! {
    static CURRENT: RefCell<Option<Timing>> = const { RefCell::new(None) };
}

pub struct Report {
    request: Option<(&'static str, u64, Option<u64>)>,
    parked: Option<Box<Timing>>,
}

pub fn begin(operation: &'static str, script_id: Option<u64>) -> Option<Report> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let request = std::env::var("AIDBG_REQUEST_TIMING").as_deref() == Ok("1");
    let mode = if matches!(operation, "snapshot" | "snapshot_symbols") {
        std::env::var("AIDBG_SNAPSHOT_TIMING").ok()
    } else {
        None
    };
    let mode = mode.as_deref().unwrap_or(if request { "1" } else { "" });
    let baseline = match mode {
        "1" | "scope-baseline" => false,
        "baseline" => true,
        _ => return None,
    };
    let started = Instant::now();
    CURRENT.with_borrow_mut(|slot| {
        *slot = Some(Timing {
            baseline,
            scope_baseline: baseline || mode == "scope-baseline",
            started,
            switched: started,
            phase: "other",
            phases: BTreeMap::new(),
            counts: BTreeMap::new(),
            details: Value::Null,
        });
    });
    Some(Report {
        parked: None,
        request: request.then(|| (operation, NEXT.fetch_add(1, Ordering::Relaxed), script_id)),
    })
}

impl Report {
    // Transfer a script's timing context with its type check. Concurrent
    // session work cannot overwrite or be charged to a compiler phase.
    pub fn park(&mut self) {
        self.parked = CURRENT.with_borrow_mut(Option::take).map(Box::new);
    }

    pub fn resume(&mut self) {
        CURRENT.with_borrow_mut(|slot| *slot = self.parked.take().map(|value| *value));
    }

    pub fn request_id(&self) -> Option<u64> {
        self.request.map(|(_, id, _)| id)
    }
}

// A pending JS promise can outlive the worker request which registered it.
// Keep this wall-clock interval separate from exclusive worker CPU phases.
pub struct AsyncWait {
    request: u64,
    script: u64,
    phase: &'static str,
    started: Instant,
    outcome: &'static str,
}

impl AsyncWait {
    pub fn new(request: u64, script: u64, phase: &'static str) -> Self {
        Self {
            request,
            script,
            phase,
            started: Instant::now(),
            outcome: "cancelled",
        }
    }

    pub fn finish(&mut self, outcome: &'static str) {
        self.outcome = outcome;
    }
}

impl Drop for AsyncWait {
    fn drop(&mut self) {
        let record = serde_json::to_value(WaitRecord {
            operation: "script_async_wait",
            request_id: self.request,
            script_id: self.script,
            phase: self.phase,
            outcome: self.outcome,
            elapsed_ns: self.started.elapsed().as_nanos() as u64,
        })
        .expect("serializable WaitRecord");
        eprintln!("aidbg request timing {record}");
    }
}

fn switch(timing: &mut Timing, next: &'static str, now: Instant) -> &'static str {
    *timing.phases.entry(timing.phase).or_default() +=
        now.duration_since(timing.switched).as_nanos() as u64;
    timing.switched = now;
    std::mem::replace(&mut timing.phase, next)
}

impl Drop for Report {
    fn drop(&mut self) {
        if let Some(mut timing) = self
            .parked
            .take()
            .map(|value| *value)
            .or_else(|| CURRENT.with_borrow_mut(Option::take))
        {
            let now = Instant::now();
            switch(&mut timing, "other", now);
            let mut record = serde_json::to_value(WorkerRecord {
                baseline: timing.baseline,
                scope_baseline: timing.scope_baseline,
                worker_ns: now.duration_since(timing.started).as_nanos() as u64,
                phases_ns: timing.phases,
                counts: timing.counts,
                details: timing.details,
            })
            .expect("serializable WorkerRecord");
            if let Some((operation, request, script)) = self.request {
                record["operation"] = serde_json::Value::from(operation);
                record["request_id"] = serde_json::Value::from(request);
                record["script_id"] = serde_json::Value::from(script);
                eprintln!("aidbg request timing {record}");
            } else {
                eprintln!("aidbg snapshot timing {record}");
            }
        }
    }
}

pub struct Phase(&'static str);

pub fn phase(name: &'static str) -> Option<Phase> {
    CURRENT.with_borrow_mut(|slot| {
        slot.as_mut()
            .map(|timing| Phase(switch(timing, name, Instant::now())))
    })
}

impl Drop for Phase {
    fn drop(&mut self) {
        CURRENT.with_borrow_mut(|slot| {
            if let Some(timing) = slot {
                switch(timing, self.0, Instant::now());
            }
        });
    }
}

pub fn measure<T>(name: &'static str, operation: impl FnOnce() -> T) -> T {
    let _phase = phase(name);
    operation()
}

pub fn count(name: &'static str) {
    count_by(name, 1);
}

pub fn count_by(name: &'static str, n: usize) {
    CURRENT.with_borrow_mut(|slot| {
        if let Some(timing) = slot {
            *timing.counts.entry(name).or_default() += n as u64;
        }
    });
}

pub fn details(make: impl FnOnce() -> Value) {
    CURRENT.with_borrow_mut(|slot| {
        if let Some(timing) = slot {
            timing.details = make();
        }
    });
}

pub fn baseline() -> bool {
    CURRENT.with_borrow(|slot| slot.as_ref().is_some_and(|timing| timing.baseline))
}

pub fn scope_baseline() -> bool {
    CURRENT.with_borrow(|slot| slot.as_ref().is_some_and(|timing| timing.scope_baseline))
}

#[derive(serde::Serialize)]
struct WaitRecord<'a> {
    operation: &'a str,
    request_id: u64,
    script_id: u64,
    phase: &'a str,
    outcome: &'a str,
    elapsed_ns: u64,
}

#[derive(serde::Serialize)]
struct WorkerRecord {
    baseline: bool,
    scope_baseline: bool,
    worker_ns: u64,
    phases_ns: BTreeMap<&'static str, u64>,
    counts: BTreeMap<&'static str, u64>,
    details: serde_json::Value,
}
