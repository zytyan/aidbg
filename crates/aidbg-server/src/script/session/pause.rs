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
}

pub(super) struct Pause {
    pub id: u64,
    pub threads: target::ScopedPause,
    pub single: bool,
    pub input: Option<(String, Instant)>,
    deadline: Instant,
}

impl State {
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
        if request.single && request.tids.as_ref().map(Vec::len) != Some(1) {
            return Err(error("withPauseThis requires exactly one thread"));
        }
        let deadline = Instant::now() + target::DEADLINE;
        let live = self.target.as_mut().ok_or_else(no_target)?.live()?;
        self.execution.set_pause_deadline(Some(deadline));
        let threads = live.pause_scope(request.tids, deadline).inspect_err(|_| {
            self.execution.set_pause_deadline(None);
        })?;
        self.next_pause += 1;
        let id = self.next_pause;
        let tids = threads.tids.clone();
        self.pause = Some(Pause { id, threads, single: request.single, deadline, input: None });
        Ok(Started { id, tids })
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
        if self.pause.as_ref().map(|p| p.id) != Some(id) {
            return Err(error("pause scope is no longer active"));
        }
        let p = self.pause.take().unwrap();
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
