use super::*;
impl Live {
    pub(super) fn hardware_hits(
        &mut self,
        tid: i32,
        slots: u64,
        address: Option<u64>,
    ) -> Result<(Vec<Event>, bool)> {
        let points: Vec<_> = self
            .slots(tid)
            .into_iter()
            .enumerate()
            .filter(|(index, (_, point))| {
                if cfg!(target_arch = "x86_64") {
                    slots & (1 << index) != 0
                } else {
                    address.is_some_and(|at| match point.kind {
                        Kind::Watch { length, .. } => at
                            .checked_sub(point.address)
                            .is_some_and(|offset| offset < length as u64),
                        _ => at == point.address,
                    })
                }
            })
            .map(|(_, point)| point)
            .collect();
        let mut hits: Vec<_> = points
            .into_iter()
            .map(|(id, point)| {
                let watch = match point.kind {
                    Kind::Watch { length, access } if cfg!(target_arch = "aarch64") => {
                        Some(WatchHit::new(length, access, None, None))
                    }
                    Kind::Watch { length, access } => {
                        Some(self.watch_hit(id, point.address, length, access))
                    }
                    _ => None,
                };
                Event::Breakpoint {
                    tid,
                    id,
                    address: point.address,
                    watch,
                }
            })
            .collect();
        let step = cfg!(target_arch = "aarch64")
            && hits
                .iter()
                .any(|hit| matches!(hit, Event::Breakpoint { watch: Some(_), .. }));
        if step {
            self.with_frozen(|live| {
                // ARM reports the watched instruction before it accesses memory.
                for hit in &mut hits {
                    if let Event::Breakpoint {
                        address,
                        watch: Some(watch),
                        ..
                    } = hit
                    {
                        watch.before = live.trace.read_word(*address, watch.length).ok();
                    }
                }
                breakpoint::disarm(tid)?;
                let stopped = live.trace.step_one(tid, Instant::now() + DEADLINE);
                if live
                    .trace
                    .threads
                    .get(&tid)
                    .is_some_and(|thread| thread.stop.is_some())
                    && !live.trace.exec_observed()
                {
                    live.program(tid)?;
                }
                if matches!(stopped?, Some(Stop::Step)) {
                    for hit in &mut hits {
                        if let Event::Breakpoint {
                            address,
                            watch: Some(watch),
                            ..
                        } = hit
                        {
                            watch.after = live.trace.read_word(*address, watch.length).ok();
                            if watch.access.is_none()
                                && watch.before.zip(watch.after).is_some_and(|(a, b)| a != b)
                            {
                                watch.access = Some("write");
                            }
                        }
                    }
                }
                Ok(())
            })?;
        }
        Ok((hits, step))
    }

    pub(super) fn watch_hit(
        &mut self,
        id: u32,
        address: u64,
        length: usize,
        configured: WatchAccess,
    ) -> WatchHit {
        let current = self.trace.read_word(address, length).ok();
        let before = self.watch_values.get(&id).copied();
        if let Some(value) = current {
            self.watch_values.insert(id, value);
        }
        WatchHit::new(length, configured, before, current)
    }

    pub fn has_runnable_stop(&self) -> bool {
        !self.fatal_pending() && self.trace.threads.iter().any(|(&tid, thread)| {
            thread.stop.is_some() && !thread.control.held() && !self.recovering_thread(tid)
        })
    }

    pub fn finish_callback(&mut self, tid: i32, decision: Option<SignalDecision>) -> Result<()> {
        let cleanup = self.cancel_step(tid);
        // The JS grant has ended even when teardown must be retried. In
        // that case the recovery queue, never a dead callback, owns the stop.
        let suppressed=self.suppressed(tid);
        if let Some(t) = self.trace.threads.get_mut(&tid) { t.control.end_callback(); }
        if suppressed {self.programmed.remove(&tid);}
        cleanup?;
        if self.recovering_thread(tid) { return Ok(()); }
        // A new signal interrupting a step still needs normal dispatch. Only
        // apply a callback decision to a delivery we have already reported.
        if self.handled(tid)
            && let Some(number) = self.trace.threads.get(&tid).and_then(|t| t.stop).and_then(delivery_number)
        {
            match decision {
                Some(SignalDecision::DeliverAndResume) => {}
                Some(action) => {
                    self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
                    if action == SignalDecision::DiscardAndStayPaused {
                        self.hold(tid, Hold::Debugger);
                    }
                }
                None if self.default_delivery(tid, number) == Delivery::HoldProcess => {
                    self.hold_fault(tid)?;
                }
                None => { self.hold(tid, Hold::Debugger); }
            }
        }
        // Release a handled hit before waking script waiters or replying to MCP.
        // A new event encountered while stepping still needs normal dispatch.
        if !self.paused(tid)
            && let Some(stop) = self.trace.threads.get(&tid).and_then(|t| t.stop)
            && (self.handled(tid) || matches!(stop, Stop::Interrupt | Stop::Step))
        {
            self.resume(tid)?;
        }
        Ok(())
    }

    pub fn close(&mut self) -> Result<()> {
        self.close_with_signal_delivery(true)
    }

    pub fn kill_and_detach(&mut self, signal: i32) -> Result<bool> {
        self.verify()?;
        self.require_idle_call()?;
        let fd = Errno::result(unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid, 0) })?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        self.verify()?;
        let cleanup = self.close_with_signal_delivery(false);
        let delivery = Errno::result(unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        });
        match delivery {
            Err(Errno::ESRCH) => cleanup.map(|()| true),
            Ok(_) => {
                cleanup?;
                let mut poll = libc::pollfd {
                    fd: pidfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // The process descriptor becomes readable once termination is confirmed.
                let timeout = if signal == libc::SIGKILL { 100 } else { 0 };
                Ok(unsafe { libc::poll(&mut poll, 1, timeout) } > 0
                    && poll.revents & libc::POLLIN != 0)
            }
            Err(issue) => Err(issue.into()),
        }
    }

    pub(super) fn close_with_signal_delivery(&mut self, deliver_signals: bool) -> Result<()> {
        self.require_idle_call()?;
        for tid in self.steps.keys().copied().collect::<Vec<_>>() {
            self.cancel_step(tid)?;
        }
        self.retry_cleanup()?;
        if self.cleanup_deadline().is_some() {
            return Err(error("Debugger cleanup is still pending. Retry detach after the thread stops."));
        }
        self.release_scratch();
        let cleanup = self.trace.close_with_signal_delivery(deliver_signals);
        if self.launched {
            let pid = Pid::from_raw(self.pid);
            if self.trace.exit.is_none() {
                let mut stdio = self.trace.take_output()?;
                if let Some(io) = &mut stdio {
                    let _ = io.drain();
                    self.trace.stdio = Some(io.archive_output());
                }
                let _ = thread::Builder::new()
                    .name("aidbg-reap".into())
                    .spawn(move || {
                        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
                        if let Some(io) = &mut stdio {
                            io.close_input();
                            while matches!(
                                waitpid(pid, Some(WaitPidFlag::WNOHANG)),
                                Ok(WaitStatus::StillAlive) | Err(Errno::EINTR)
                            ) {
                                let _ = io.drain();
                                thread::sleep(Duration::from_millis(20));
                            }
                        } else {
                            while matches!(waitpid(pid, None), Err(Errno::EINTR)) {}
                        }
                    });
            }
            self.launched = false;
        }
        if cleanup.ok() {
            Ok(())
        } else {
            Err(error(format!(
                "ptrace cleanup: {}",
                serde_json::to_string(&cleanup)?
            )))
        }
    }
}
