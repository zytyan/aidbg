use super::*;

#[derive(serde::Deserialize)]
pub(super) struct Request {
    tids: Option<Vec<i32>>,
    single: bool,
}

#[derive(serde::Serialize)]
pub(super) struct Started {
    id: u64,
    tids: Vec<i32>,
    identities: Vec<u64>,
}

pub(super) struct Pause {
    pub id: u64,
    pub threads: target::ScopedPause,
    pub eval_cache: target::expression::ReadCache,
    pub single: bool,
    pub input: Option<(String, Instant)>,
    deadline: Instant,
}

// Only the caller's stop is lent to a running target function. Other
// callbacks get their own deadlines and cannot release its original stop.
pub(super) struct Suspended {
    pub tid: i32,
    since: Instant,
    pause: Option<Pause>,
    pub sequences: Option<Vec<u64>>,
    deadline: Option<Instant>,
    pub release: bool,
}

impl State {
    pub(super) fn clear_eval_cache(&mut self) {
        if let Some(p) = &mut self.pause { p.eval_cache.clear(); }
    }

    pub(super) fn require_idle_call(&self) -> Result<()> {
        if let Some(Target::Live(live)) = &self.target { live.require_idle_call()?; }
        Ok(())
    }

    pub(super) fn check_call(&mut self) -> Result<()> {
        self.clear_eval_cache();
        self.require_idle_call()?;
        if self.pause.as_ref().is_some_and(|p|p.input.is_some()) {
            return Err(error("Cannot call a target function while waiting for input."));
        }
        Ok(())
    }

    pub(super) fn suspend_call(&mut self, tid:i32) {
        self.suspended = Some(Suspended {
            tid, since: Instant::now(), pause:self.pause.take(),
            sequences:self.dispatches.remove(&tid),
            deadline:self.execution.pause_deadline.get(), release:false,
        });
        self.calling.store(true, Ordering::Release);
        self.execution.set_pause_deadline(None);
    }

    pub(super) fn restore_call(&mut self) {
        let Some(mut call) = self.suspended.take() else { return };
        let elapsed = call.since.elapsed();
        self.calling.store(false, Ordering::Release);
        if let Some(p) = &mut call.pause { p.deadline += elapsed; }
        self.pause = call.pause;
        self.execution.set_pause_deadline(call.deadline.map(|end|end + elapsed));
        if let Some(sequences) = call.sequences {
            let token = sequences[0];
            self.dispatches.insert(call.tid, sequences);
            if call.release { self.complete_callback(call.tid,token,None); }
        }
        if call.release && let Some(p) = &self.pause {
            let _ = self.end_pause(p.id);
        }
    }

    pub(super) fn in_pause(&self) -> bool {
        self.pause.is_some() || !self.dispatches.is_empty()
    }

    pub(super) fn require_outside_pause(&self) -> Result<()> {
        if self.in_pause() {
            return Err(error("finish the pause or hit callback before waiting or changing target control"));
        }
        Ok(())
    }

    pub(super) fn active_deadline(&self) -> Option<Instant> {
        self.pause.as_ref().filter(|p| p.input.is_none()).map(|p| p.deadline)
    }

    pub(super) fn begin_pause(&mut self, request: Request) -> Result<Started> {
        self.require_outside_pause()?;
        self.require_idle_call()?;
        if request.single && request.tids.as_ref().map(Vec::len) != Some(1) {
            return Err(error("withPauseThis requires exactly one thread"));
        }
        let deadline = Instant::now() + target::DEADLINE;
        let live = self.target.as_mut().ok_or_else(no_target)?.live()?;
        let id = self.next_pause.checked_add(1).ok_or_else(||error("Pause IDs exhausted"))?;
        self.execution.set_pause_deadline(Some(deadline));
        let threads = live.pause_scope(id, request.tids, deadline).inspect_err(|_| {
            self.execution.set_pause_deadline(None);
        })?;
        self.next_pause = id;
        let tids = threads.tids.clone();
        let identities = threads.identities().to_vec();
        for &tid in &tids {crate::audit::record(||crate::audit::Event::Scope{scope:id,tid,state:"acquired"});}
        self.pause = Some(Pause { id, threads, eval_cache: Default::default(), single: request.single, deadline, input: None });
        Ok(Started { id, tids, identities })
    }

    pub(super) fn poll_steps(&mut self) -> Result<Option<Vec<target::StepCompletion>>> {
        let Some(Target::Live(live)) = &mut self.target else { return Ok(None) };
        if !live.has_steps() { return Ok(None); }
        let completed = live.poll_steps(&self.signals)?;
        if completed.is_empty() {
            let free = self.dispatches.keys().all(|&tid| live.running_step(tid))
                && self.pause.as_ref().is_none_or(|p| p.threads.tids.iter().all(|&tid| live.running_step(tid)));
            let start = Instant::now();
            live.wait_for_step(start + Duration::from_millis(5))?;
            // Only exclude native waits with every controlled thread running.
            // JS work, single-stepping and temporary freezes still cost budget.
            if free && let Some(end) = self.execution.pause_deadline.get() {
                let elapsed = start.elapsed();
                if let Some(p) = &mut self.pause { p.deadline += elapsed; }
                self.execution.set_pause_deadline(Some(end + elapsed));
            }
        }
        Ok(Some(completed))
    }

    pub(super) fn resume_budget(&mut self, handler: &str) {
        if let Some(p) = &mut self.pause
            && let Some((id, since)) = &p.input
            && id == handler
        {
            p.deadline += since.elapsed();
            p.input = None;
            self.execution.set_pause_deadline(Some(p.deadline));
        }
    }

    pub(super) fn end_pause(&mut self, id: u64) -> Result<()> {
        if let Some(call) = &mut self.suspended && call.pause.as_ref().is_some_and(|p|p.id==id) {
            call.release = true;
            return Ok(());
        }
        if self.pause.as_ref().map(|p| p.id) != Some(id) {
            return Err(error("pause scope is no longer active"));
        }
        let p = self.pause.take().unwrap();
        self.contexts.close_pause(id);
        for &tid in &p.threads.tids {crate::audit::record(||crate::audit::Event::Scope{scope:id,tid,state:"release_requested"});}
        if let Some((handler, _)) = &p.input { self.waiting.remove(handler); }
        let cleanup = self.target.as_mut().ok_or_else(no_target)?.live()?.release_scope(p.threads);
        if self.dispatches.is_empty() { self.execution.set_pause_deadline(None); }
        cleanup?;
        if Instant::now() >= p.deadline && p.input.is_none() {
            return Err(error("PAUSE_TIMEOUT: capture less data or move work outside the callback"));
        }
        Ok(())
    }

    // QuickJS may interrupt a job without running JS finally blocks. The native
    // owner must release stops even if the promise cannot settle.
    pub(super) fn expire_pauses(&mut self) {
        if let Some(p) = &self.pause && p.input.is_none() {
            let id = p.id;
            if let Err(err) = self.end_pause(id) && !err.to_string().starts_with("PAUSE_TIMEOUT") {
                self.target_error = Some(err.to_string());
            }
        }
        let active: Vec<_> = self.dispatches.iter().map(|(&tid, seq)| (tid, seq[0])).collect();
        for (tid, token) in active {
            self.complete_callback(tid, token, None);
        }
        self.execution.set_pause_deadline(None);
    }
}
