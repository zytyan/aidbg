use crate::{Result, error};
use aidbg_model::session::{StopEvent, WaitingEvent};
use serde::Deserialize;
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(super) enum Delivery {
    Single(Box<StopEvent>),
    Terminal {
        kind: &'static str,
    },
}

use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

pub(super) const QUEUE_LIMIT: usize = 4096;
pub(super) const DEFAULT_TIMEOUT_MS: u64 = 180_000;
const MAX_WAITERS: usize = 64;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    ThreadExit,
    ProcessExit,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Request {
    pub script_stack: Option<String>,
    pub kind: Kind,
    pub script_id: Option<u64>,
    pub tid: Option<i32>,
    pub timeout_ms: Option<u64>,
}

struct Wait {
    timing: Option<crate::snapshot_timing::AsyncWait>,
    kind: Kind,
    script_id: Option<u64>,
    tid: Option<i32>,
    deadline: Instant,
}

impl Wait {
    fn matches(&self, event: &Entry) -> bool {
        let row = &event.row;
        row.kind == "exit" && match self.kind {
            Kind::ProcessExit => row.scope.as_deref() == Some("process"),
            Kind::ThreadExit => row.tid == self.tid,
        }
    }
}

struct Entry {
    row: StopEvent,
    ready: bool,
}

#[derive(Default)]
pub(super) struct Queue {
    sequence: u64,
    next_wait: u64,
    events: VecDeque<Entry>,
    waiters: BTreeMap<u64, Wait>,
    dropped: u64,
    terminal: bool,
    exited: BTreeMap<i32, u64>,
}

impl Queue {
    pub fn next_deadline(&self) -> Option<Instant> {
        self.waiters.values().map(|wait| wait.deadline).min()
    }

    pub fn reset(&mut self) {
        self.events.clear();
        self.dropped = 0;
        self.waiters.clear();
        self.terminal = false;
        self.exited.clear();
    }

    pub fn follow_fork(&mut self, old_threads: Vec<i32>) {
        self.events.clear();
        self.dropped = 0;
        self.terminal = false;
        self.exited.clear();
        self.exited
            .extend(old_threads.into_iter().map(|tid| (tid, self.sequence)));
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    // An unfinished callback still owns its stop. Only completed history may be evicted.
    pub fn trim_history(&mut self) {
        while self.events.len() > QUEUE_LIMIT {
            let Some(index) = self
                .events
                .iter()
                .position(|entry| entry.ready && entry.row.scope.as_deref() != Some("process"))
            else {
                break;
            };
            self.events.remove(index);
            self.dropped += 1;
        }
    }

    pub fn push(&mut self, mut row: StopEvent, ready: bool) -> u64 {
        self.sequence += 1;
        row.sequence = Some(self.sequence);
        if row.kind == "exit" {
            if row.scope.as_deref() == Some("process") {
                self.terminal = true;
            } else if let Some(tid) = row.tid {
                self.exited.insert(tid, self.sequence);
            }
        }
        self.events.push_back(Entry { row, ready });
        self.trim_history();
        self.sequence
    }

    pub fn resurrect(&mut self, tids: impl IntoIterator<Item = i32>) {
        for tid in tids {
            self.exited.remove(&tid);
        }
    }

    pub fn complete(&mut self, sequence: u64, paused: bool) {
        if let Some(entry) = self
            .events
            .iter_mut()
            .find(|entry| entry.row.sequence == Some(sequence))
        {
            entry.row.paused = Some(paused);
            entry.ready = true;
        }
    }

    pub fn row(&self, sequence: u64) -> Option<&StopEvent> {
        self.events
            .iter()
            .find(|entry| entry.row.sequence == Some(sequence))
            .map(|entry| &entry.row)
    }

    pub fn register(
        &mut self,
        request: &Request,
        timing: Option<crate::snapshot_timing::AsyncWait>,
    ) -> Result<u64> {
        if self.waiters.len() == MAX_WAITERS {
            return Err(error("too many active event waits"));
        }
        let timeout = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if timeout > 86_400_000 {
            return Err(error("timeoutMs must be between 0 and 86400000"));
        }
        let wait = Wait {
            timing,
            kind: request.kind,
            script_id: request.script_id,
            tid: request.tid,
            deadline: Instant::now() + Duration::from_millis(timeout),
        };
        self.next_wait += 1;
        self.waiters.insert(self.next_wait, wait);
        Ok(self.next_wait)
    }

    fn ended(&self, wait: &Wait) -> bool {
        self.terminal || wait.tid.is_some_and(|tid| self.exited.contains_key(&tid))
    }

    pub fn poll(&mut self, now: Instant) -> Vec<(u64, Delivery)> {
        let mut results = Vec::new();
        let mut completed = Vec::new();
        for (&id, wait) in &self.waiters {
            // A process-exit waiter can sleep through arbitrarily many thread exits.
            let first = if wait.kind == Kind::ProcessExit && !self.terminal {
                None
            } else {
                self.events
                    .iter()
                    .position(|entry| wait.matches(entry))
            };
            let mut result = None;
            if let Some(index) = first {
                let row = self.events.remove(index).unwrap().row;
                result = Some(Delivery::Single(Box::new(row)));
            } else if self.ended(wait) {
                result = Some(Delivery::Terminal { kind: "ended" });
            } else if now >= wait.deadline {
                result = Some(Delivery::Terminal { kind: "timeout" });
            }
            if let Some(result) = result {
                let outcome = match &result {
                    Delivery::Terminal { kind: "timeout" } => "timeout",
                    Delivery::Terminal { kind: "ended" } => "ended",
                    _ => "event",
                };
                completed.push((id, outcome));
                results.push((id, result));
            }
        }
        for (id, outcome) in completed {
            if let Some(mut timing) = self.waiters.remove(&id).and_then(|w| w.timing) {
                timing.finish(outcome);
            }
        }
        results
    }

    pub fn pending(&self) -> impl Iterator<Item = &StopEvent> {
        self.events.iter().map(|entry| &entry.row)
    }

    pub fn status(&self) -> Vec<WaitingEvent> {
        self.waiters
            .iter()
            .map(|(&id, wait)| {
                let kind = match wait.kind {
                    Kind::ThreadExit => "thread_exit",
                    Kind::ProcessExit => "process_exit",
                };
                WaitingEvent {
                    id,
                    kind: kind.into(),
                    tid: wait.tid,
                    script_id: wait.script_id,
                }
            })
            .collect()
    }
}
