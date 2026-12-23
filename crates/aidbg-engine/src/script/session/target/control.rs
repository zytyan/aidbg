//! All temporary stops are returned through the same ownership check.
//! A scope is an exclusive grant for a script. Read-only sampling must
//! never acquire that grant or cancel an asynchronous step.
use super::*;

pub struct ScopedPause {
    pub tids: Vec<i32>,
    pub id: u64,
    identities: Vec<u64>,
}

impl ScopedPause {
    /// Identity at acquisition, in the same order as `tids`.
    pub fn identities(&self) -> &[u64] { &self.identities }
}

#[derive(Clone, Copy)]
pub(super) struct ReadStop {
    tid: i32,
    identity: u64,
}

pub(crate) type StoppedBefore = BTreeMap<i32, u64>;

#[derive(Default)]
pub(super) struct ControlCleanup {
    pub(super) tasks: BTreeMap<(i32, u64), script_step::StepTask>,
    pub(super) sites: BTreeSet<u64>,
    pub(super) hardware: BTreeSet<(i32, u64)>,
    pub(super) last_error: Option<String>,
    retry_at: Option<Instant>,
    #[cfg(test)]
    pub(super) fail_next: bool,
    #[cfg(test)]
    pub(super) fail_program: usize,
}

impl ControlCleanup {
    fn pending(&self) -> bool {
        !self.tasks.is_empty() || !self.sites.is_empty() || !self.hardware.is_empty()
    }
}

impl Live {
    pub(super) fn recovering_thread(&self, tid: i32) -> bool {
        self.cleanup.pending() && self.trace.threads.get(&tid).is_some_and(|t| {
            let key = (tid, t.identity);
            self.cleanup.tasks.contains_key(&key) || self.cleanup.hardware.contains(&key)
        })
    }

    pub fn cleanup_deadline(&self) -> Option<Instant> {
        self.cleanup.pending().then(|| self.cleanup.retry_at.unwrap_or_else(Instant::now))
    }

    pub(super) fn retry_cleanup(&mut self) -> Result<()> {
        let result = self.retry_step_cleanup().and(self.restore_hardware());
        self.cleanup.last_error = result.as_ref().err().map(ToString::to_string);
        self.cleanup.retry_at = self.cleanup.pending().then(|| Instant::now() + Duration::from_millis(50));
        result
    }

    pub fn paused(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.paused())
    }

    pub(super) fn in_callback(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.callback())
    }

    pub(super) fn held(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.held())
    }

    pub(super) fn handled(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.handled)
    }

    pub(super) fn suppressed(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.suppressed())
    }

    pub(super) fn hold(&mut self, tid:i32, reason: Hold) {
        if let Some(t) = self.trace.threads.get_mut(&tid) { t.control.hold = Some(reason); }
    }

    pub(super) fn unhold(&mut self, tid:i32) {
        if let Some(t) = self.trace.threads.get_mut(&tid) { t.control.hold = None; }
    }

    pub(crate) fn stopped_before(&self) -> StoppedBefore {
        self.trace.threads.iter().filter_map(|(&tid,t)| t.stop.map(|_| (tid,t.identity))).collect()
    }

    // A new event always belongs to dispatch. Never consume a signal or a
    // breakpoint on behalf of a read, even if it raced our interrupt.
    pub(super) fn release_interrupt(&mut self, tid: i32, identity: u64, allow_step: bool) -> Result<()> {
        if let Some(thread) = self.trace.threads.get(&tid)
            && thread.identity == identity && !thread.control.held()
            && !self.steps.contains_key(&tid) && !self.recovering_thread(tid)
            && (matches!(thread.stop, Some(Stop::Interrupt))
                || allow_step && matches!(thread.stop, Some(Stop::Step)))
        {
            self.resume(tid)?;
        }
        Ok(())
    }

    pub(crate) fn restore_temporary_stops(&mut self, previous: &StoppedBefore) -> Result<()> {
        let mut cleanup = Ok(());
        for tid in self.tids() {
            let identity = self.trace.threads[&tid].identity;
            if previous.get(&tid) != Some(&identity) {
                cleanup = cleanup.and(self.release_interrupt(tid, identity, false));
            }
        }
        cleanup
    }

    pub(super) fn stop_for_read(&mut self, tid:i32, deadline:Instant) -> Result<Option<ReadStop>> {
        let identity = self.identity(tid)?;
        let running = self.thread_running(tid);
        if self.recovering_thread(tid) { return Err(error("Thread is waiting for debugger cleanup")); }
        if running && self.steps.contains_key(&tid) {
            return Err(error("Thread has a pending step. Await it before inspecting the thread."));
        }
        let stop = self.trace.stop_thread(tid, deadline);
        if let Err(issue) = stop {
            if running { self.release_interrupt(tid, identity, false)?; }
            return Err(issue);
        }
        if self.identity(tid)? != identity { return Err(error("Thread changed during read")); }
        Ok(running.then_some(ReadStop { tid, identity }))
    }

    pub(super) fn release_read(&mut self, stop: ReadStop) -> Result<()> {
        self.release_interrupt(stop.tid, stop.identity, false)
    }

    pub fn pause_scope(&mut self, id: u64, selected: Option<Vec<i32>>, deadline: Instant) -> Result<ScopedPause> {
        self.verify()?;
        let previous = self.stopped_before();
        let acquire = (|| {
            let tids = match selected {
                Some(tids) => {
                    if tids.is_empty() || tids.iter().collect::<BTreeSet<_>>().len() != tids.len() {
                        return Err(error("expected a nonempty list of distinct thread IDs"));
                    }
                    let identities = tids.iter().map(|&tid| self.identity(tid)).collect::<Result<Vec<_>>>()?;
                    for (&tid, identity) in tids.iter().zip(identities) {
                        self.trace.stop_thread(tid, deadline)?;
                        if self.identity(tid)? != identity { return Err(error("Thread changed while pausing")); }
                    }
                    tids
                }
                None => { self.trace.freeze(deadline)?; self.tids() }
            };
            if Instant::now() >= deadline { return Err(error("PAUSE_TIMEOUT")); }
            let mut identities = Vec::with_capacity(tids.len());
            for &tid in &tids {
                identities.push(self.identity(tid)?);
                let thread = &self.trace.threads[&tid];
                if thread.control.callback() || thread.control.scope.is_some() || self.steps.contains_key(&tid) || self.recovering_thread(tid) {
                    return Err(error("thread is controlled by a callback"));
                }
                if !thread.control.paused() && !matches!(thread.stop, Some(Stop::Interrupt | Stop::Step)) {
                    return Err(error("thread has a pending target event"));
                }
            }
            for tid in &tids { self.trace.threads.get_mut(tid).unwrap().control.scope = Some(id); }
            Ok(ScopedPause { tids, id, identities })
        })();
        if acquire.is_err() { self.restore_temporary_stops(&previous)?; }
        acquire
    }

    pub fn release_scope(&mut self, scope: ScopedPause) -> Result<()> {
        let mut result = Ok(());
        for (tid,identity) in scope.tids.into_iter().zip(scope.identities) {
            if !self.trace.threads.get(&tid).is_some_and(|t| t.identity == identity && t.control.scope == Some(scope.id)) {
                continue;
            }
            let cleanup = self.cancel_step(tid);
            if let Some(t) = self.trace.threads.get_mut(&tid)
                && t.identity == identity && t.control.scope == Some(scope.id)
            {
                t.control.scope = None;
            }
            result = result.and(cleanup.and_then(|()| self.release_interrupt(tid,identity,true)));
        }
        result
    }
}
