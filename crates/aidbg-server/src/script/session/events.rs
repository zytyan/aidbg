use crate::{Result, error};
use aidbg_model::session::{StopEvent, WaitingEvent};
use serde::Deserialize;
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(super) enum Delivery {
    Single(Box<StopEvent>),
    Batch {
        kind: &'static str,
        events: Vec<StopEvent>,
    },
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
const MAX_BATCH: usize = 64;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Stop,
    Hit,
    ThreadExit,
    ProcessExit,
    Batch,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Request {
    pub script_stack: Option<String>,
    pub handoff_tid: Option<i32>,
    pub handoff: Option<u64>,
    pub pass: Option<bool>,
    pub kind: Kind,
    pub script_id: Option<u64>,
    pub tid: Option<i32>,
    pub timeout_ms: Option<u64>,
    pub resume: Option<bool>,
    pub locked: Option<bool>,
    pub fresh: Option<bool>,
    pub paused_only: Option<bool>,
    pub limit: Option<usize>,
}

struct Wait {
    timing: Option<crate::snapshot_timing::AsyncWait>,
    kind: Kind,
    script_id: Option<u64>,
    paused_only: bool,
    locked: bool,
    tid: Option<i32>,
    after: u64,
    deadline: Instant,
    limit: usize,
}

impl Wait {
    fn deliverable(&self, event: &Entry, held: &impl Fn(i32, u64) -> bool) -> bool {
        self.matches(event)
            && (!self.paused_only
                || !event.ready
                || event.row.kind == "exit"
                || is_held(&event.row, held))
    }

    fn matches(&self, event: &Entry) -> bool {
        let row = &event.row;
        let terminal = row.kind == "exit";
        let process = terminal && row.scope.as_deref() == Some("process");
        let tid_matches = self.tid.is_none_or(|tid| row.tid == Some(tid));
        if row.sequence.unwrap_or_default() <= self.after {
            return false;
        }
        match self.kind {
            Kind::ProcessExit => process,
            Kind::ThreadExit => terminal && tid_matches,
            Kind::Hit => {
                process
                    || (tid_matches
                        && (terminal || row.kind == "breakpoint" || row.kind == "watchpoint"))
            }
            Kind::Batch | Kind::Stop => process || row.kind == "fork" || tid_matches,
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
    pub fn scheduler_locked(&self) -> bool {
        self.waiters.values().any(|w| w.locked)
    }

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

    pub fn is_breakpoint(&self, sequence: u64) -> bool {
        self.events
            .iter()
            .find(|entry| entry.row.sequence == Some(sequence))
            .is_some_and(|entry| entry.row.kind == "breakpoint" || entry.row.kind == "watchpoint")
    }

    pub fn interested(&self, sequence: u64) -> bool {
        self.events
            .iter()
            .find(|entry| entry.row.sequence == Some(sequence))
            .is_some_and(|entry| self.waiters.values().any(|wait| wait.matches(entry)))
    }

    pub fn register(
        &mut self,
        request: &Request,
        timing: Option<crate::snapshot_timing::AsyncWait>,
        held: impl Fn(i32, u64) -> bool,
    ) -> Result<(u64, bool)> {
        if self.waiters.len() == MAX_WAITERS {
            return Err(error("too many active event waits"));
        }
        let timeout = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if timeout > 86_400_000 {
            return Err(error("timeoutMs must be between 0 and 86400000"));
        }
        let limit = request
            .limit
            .unwrap_or(if request.tid.is_some() { 1 } else { 16 });
        if !(1..=MAX_BATCH).contains(&limit) {
            return Err(error("event batch limit must be in 1..=64"));
        }
        let wait = Wait {
            timing,
            kind: request.kind,
            script_id: request.script_id,
            paused_only: request.paused_only == Some(true),
            locked: request.locked == Some(true),
            tid: request.tid,
            after: if request.fresh == Some(true) {
                self.sequence
            } else {
                0
            },
            deadline: Instant::now() + Duration::from_millis(timeout),
            limit,
        };
        let resume = request.resume == Some(true)
            && !self.ended(&wait)
            && !self
                .events
                .iter()
                .any(|entry| wait.deliverable(entry, &held));
        self.next_wait += 1;
        self.waiters.insert(self.next_wait, wait);
        Ok((self.next_wait, resume))
    }

    pub fn remove(&mut self, id: u64) {
        self.waiters.remove(&id);
    }

    fn ended(&self, wait: &Wait) -> bool {
        self.terminal || wait.tid.is_some_and(|tid| self.exited.contains_key(&tid))
    }

    pub fn poll(&mut self, now: Instant, held: impl Fn(i32, u64) -> bool) -> Vec<(u64, Delivery)> {
        let mut results = Vec::new();
        let mut completed = Vec::new();
        for (&id, wait) in &self.waiters {
            // A process-exit waiter can sleep through arbitrarily many thread exits.
            let first = if wait.kind == Kind::ProcessExit && !self.terminal {
                None
            } else {
                self.events
                    .iter()
                    .position(|entry| wait.deliverable(entry, &held))
            };
            let mut result = None;
            if let Some(index) = first
                && self.events[index].ready
            {
                let mut row = self.events.remove(index).unwrap().row;
                refresh_paused(&mut row, &held);
                if wait.kind == Kind::Batch && row.kind != "exit" {
                    let mut batch = vec![row];
                    let mut index = index;
                    while index < self.events.len() && batch.len() < wait.limit {
                        let next = &self.events[index];
                        if !wait.matches(next) {
                            index += 1;
                            continue;
                        }
                        if !next.ready || next.row.kind == "exit" {
                            break;
                        }
                        let mut row = self.events.remove(index).unwrap().row;
                        refresh_paused(&mut row, &held);
                        batch.push(row);
                    }
                    result = Some(Delivery::Batch {
                        kind: "stops",
                        events: batch,
                    });
                } else {
                    result = Some(Delivery::Single(Box::new(row)));
                }
            } else if first.is_none() && self.ended(wait) {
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
                    Kind::Stop => "stop",
                    Kind::Hit => "hit",
                    Kind::ThreadExit => "thread_exit",
                    Kind::ProcessExit => "process_exit",
                    Kind::Batch => "stops",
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

fn is_held(row: &StopEvent, held: &impl Fn(i32, u64) -> bool) -> bool {
    row.paused == Some(true)
        && row
            .tid
            .zip(row.sequence)
            .is_some_and(|(tid, seq)| held(tid, seq))
}
fn refresh_paused(row: &mut StopEvent, held: &impl Fn(i32, u64) -> bool) {
    if row.paused == Some(true) {
        row.paused = Some(is_held(row, held));
    }
}
