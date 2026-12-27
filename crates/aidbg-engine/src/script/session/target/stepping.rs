use super::*;
impl Live {
    pub(super) fn step(&mut self, tid: i32, args: &api::StepArgs) -> Result<api::StepResult> {
        if self.fatal_pending() { return Err(error("resolve the pending fatal signal before stepping")); }
        if !self.held(tid) {
            return Err(error(
                "thread is not controlled by the debugger. Use a paused thread in the interactive debugger. For sampling use c_run with aidbg_wait and aidbg_hit.",
            ));
        }
        let deadline = args.deadline.unwrap_or_else(|| Instant::now() + DEADLINE);
        if Instant::now() >= deadline { return Err(error("PAUSE_TIMEOUT")); }
        if self.has_steps() { return Err(error("Cannot start interactive stepping during a script step")); }
        self.verify()?;
        self.identity(tid)?;
        // Interactive GDB drives the same task to completion. Only its peer
        // scheduling and the all-stop result differ from a temporary event stop.
        let result = (|| {
            if args.all_stop {
                for peer in self.tids().into_iter().filter(|other| *other != tid) {
                    self.continue_threads(Some(peer))?;
                }
            }
            let mut request = args.clone();
            request.deadline = Some(deadline);
            self.start_step(0, request)?;
            let result = (|| loop {
                if Instant::now() >= deadline { return Err(error("step deadline exceeded")); }
                if let Some(done) = self.poll_steps()?.pop() {
                    return done.error.map_or(Ok(()), |e| Err(error(e)));
                }
                if let Some(peer) = self.check_step_peers(tid, true)? {
                    return Err(error(format!("step interrupted by thread {peer}")));
                }
                self.wait_for_step(deadline)?;
            })();
            self.cancel_step(tid)?;
            result
        })();
        // Even an interrupted or timed-out GDB command must leave the inferior
        // stopped. Script thread control instead preserves sibling ownership.
        if args.all_stop && !self.trace.threads.is_empty() {
            if self.trace.threads.len() > 1 || self.thread_running(tid) {
                self.trace.freeze(Instant::now() + DEADLINE)?;
            }
            let peer = self.check_step_peers(tid, false);
            for t in self.trace.threads.values_mut() { t.control.hold.get_or_insert(Hold::Debugger); }
            let event = match peer? {
                Some(peer) => Some(peer),
                None if result.is_err() && self.new_step_event(tid)? => Some(tid),
                None => None,
            };
            if let Some(stopped) = event
                && !self.owns_event_stop(stopped)
            {
                // The session tick will publish this stop into its normal event queue.
                return Ok(api::StepResult::Interrupted {
                    interrupted: stopped,
                });
            }
        }
        result?;
        if args.return_pc {
            return Ok(api::StepResult::Advanced(aidbg_model::VAddr(
                self.step_position(tid)?.0,
            )));
        }
        Ok(api::StepResult::Complete)
    }

    pub(super) fn step_position(&self, tid: i32) -> Result<(u64, u64)> {
        let (pc, sp) = regs::pc_sp(tid)?;
        // x86 reports the address after INT3. step_software executes the original instruction.
        let pc = match self.trace.threads.get(&tid).and_then(|t| t.stop) {
            Some(Stop::Software { address, .. }) => address,
            _ => pc,
        };
        Ok((pc, sp))
    }

    pub(super) fn filtered_syscall(&mut self, tid: i32) -> Result<bool> {
        let catches = [
            self.syscall_catches.get(&Some(tid)),
            self.syscall_catches.get(&None),
        ];
        crate::script::session::syscalls::consume_filtered_stop(
            tid,
            &mut self.syscall_entries,
            catches,
        )
    }

    pub(super) fn new_step_event(&mut self, tid: i32) -> Result<bool> {
        if self.handled(tid) {
            return Ok(false);
        }
        Ok(match self.trace.threads.get(&tid).and_then(|t| t.stop) {
            Some(Stop::Software { address }) => {
                Some(address) != self.loader_hook
                    && self.points.values().any(|p| {
                        p.active
                            && p.kind == Kind::Software
                            && p.address == address
                            && p.thread.is_none_or(|(id, _)| id == tid)
                    })
            }
            Some(Stop::Breakpoint { .. } | Stop::Delivery(_) | Stop::UnnamedDelivery(_)) => true,
            Some(Stop::Syscall) if self.filtered_syscall(tid)? => {
                self.trace.threads.get_mut(&tid).unwrap().control.handled = true;
                false
            }
            Some(Stop::Syscall) => true,
            _ => false,
        })
    }

    // Leave user events untouched for dispatch. During a hardware run, service
    // internal syscall and clone stops so peers can still make progress.
    pub(super) fn check_step_peers(&mut self, tid: i32, running: bool) -> Result<Option<i32>> {
        let stopped: Vec<_> = self
            .trace
            .threads
            .iter()
            .filter_map(|(&peer, t)| {
                if peer == tid || self.paused(peer) || self.owns_event_stop(peer) {
                    None
                } else {
                    t.stop.map(|stop| (peer, stop, t.newborn))
                }
            })
            .collect();
        for (peer, stop, newborn) in stopped {
            if self.new_step_event(peer)? {
                return Ok(Some(peer));
            }
            if !running {
                continue;
            }
            match stop {
                Stop::Interrupt if newborn => self.resume(peer)?,
                Stop::Event(libc::PTRACE_EVENT_CLONE) | Stop::Syscall => self.resume(peer)?,
                // Fork, exec or a shared code patch needs ordinary session handling.
                Stop::Event(_) | Stop::Software { .. } => {
                    return Err(error(format!("step interrupted by thread {peer}")));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    pub(super) fn coredump(
        &mut self,
        path: &Path,
        kind: &str,
        state_dir: &Path,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<Query<()>> {
        if !path.is_absolute() {
            return Err(error("coredump output must be an absolute server path"));
        }
        let mode = match kind {
            "minimal" => CoreMode::CoreLite,
            "stack-4k" => CoreMode::CoreStack4k,
            "stack" => CoreMode::CoreStack,
            "standard" => CoreMode::CoreStandard,
            "extended" => CoreMode::CoreExtended,
            "full" => CoreMode::CoreFull,
            _ => return Err(error("unknown coredump kind")),
        };
        let options =
            coredump::CaptureOptions::new(mode, coredump::DEFAULT_TIMEOUT_MS, None, None)?
                .for_process(self.start);
        self.verify()?;
        let dump = coredump::prepare_with_trace(
            self.pid, mode, options, state_dir,
            &|| cancelled.load(std::sync::atomic::Ordering::Relaxed),
            || {}, Some(self),
        )?;
        let path = path.to_owned();
        Ok(Box::new(move || {
            let mut temp = tempfile::NamedTempFile::new_in(
                path.parent().ok_or_else(|| error("missing output directory"))?,
            )?;
            temp.write_all(&dump.header)?;
            io::copy(&mut File::open(dump.payload.path())?, &mut temp)?;
            temp.persist_noclobber(path)?;
            Ok(())
        }))
    }
}
