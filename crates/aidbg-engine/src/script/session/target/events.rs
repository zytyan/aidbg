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

    pub(super) fn traced(&self, tid: i32) -> bool {
        self.branch_record.contains_key(&tid)
            || self.points.values().any(|p| {
                p.active
                    && p.software_watch
                    && p.thread.is_none_or(|(target, identity)| {
                        target == tid
                            && self
                                .trace
                                .threads
                                .get(&tid)
                                .is_some_and(|t| t.identity == identity)
                    })
            })
    }

    pub fn has_runnable_stop(&self) -> bool {
        !self.fatal_pending() && self.trace.threads.iter().any(|(&tid, thread)| {
            thread.stop.is_some()
                && !self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
        })
    }

    pub(super) fn next_software_thread(&mut self) -> Option<i32> {
        let eligible = |&&tid: &&i32| {
            !self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
                && !self.trace.stepping(tid)
                && self.traced(tid)
        };
        let threads = self.trace.threads.keys();
        let tid = threads
            .clone()
            .filter(eligible)
            .copied()
            .find(|&tid| tid > self.last_software_tid)
            .or_else(|| threads.filter(eligible).copied().next())?;
        self.last_software_tid = tid;
        Some(tid)
    }

    pub(super) fn observe_instruction(&mut self, tid: i32) -> Result<Vec<Event>> {
        self.with_frozen(|live| {
            let stop = live
                .trace
                .threads
                .get(&tid)
                .ok_or_else(|| crate::error("thread exited"))?
                .stop;
            let deadline = Instant::now() + DEADLINE;
            // Give pending delivery and hardware stops their normal event handling.
            if !matches!(
                stop,
                Some(Stop::Interrupt | Stop::Step | Stop::ExecBoundary)
            ) {
                if live.handled_stops.contains(&tid) {
                    live.resume(tid)?;
                }
                return Ok(Vec::new());
            }
            let state = regs::read(tid)?;
            let pc = state.stack.get(regs::PC)?;
            let decoded = crate::script::session::instruction::decode(&live.trace, pc, &state).ok();
            let identity = live.identity(tid)?;
            let watched: Vec<_> = live
                .points
                .iter()
                .filter(|(_, p)| {
                    p.active
                        && p.software_watch
                        && p.thread.is_none_or(|target| target == (tid, identity))
                })
                .filter_map(|(&id, p)| {
                    let Kind::Watch { length, access } = p.kind else {
                        return None;
                    };
                    Some((
                        id,
                        p.address,
                        length,
                        access,
                        live.trace.read_word(p.address, length).ok()?,
                    ))
                })
                .collect();
            let stop = live.trace.step_one(tid, deadline);
            live.handled_stops.remove(&tid);
            if live.trace.stepping(tid) && Instant::now() >= deadline {
                return Ok(Vec::new());
            }
            if !matches!(stop?, Some(Stop::Step)) {
                return Ok(Vec::new());
            }
            if let Some((_, all)) = live.branch_record.get(&tid)
                && let Some(insn) = &decoded
                && insn.flow.is_branch()
                && live.branches.len() < 256
                && let Ok((next, _)) = regs::pc_sp(tid)
            {
                let mut registers = state.general;
                if !all {
                    registers.retain(|name, _| {
                        insn.registers.contains(name)
                            || matches!(name.as_str(), "rip" | "pc" | "eflags" | "pstate")
                    });
                }
                live.branches.push(
                    serde_json::to_value(Branch {
                        kind: "branch",
                        tid,
                        pc: hex(pc),
                        next_pc: hex(next),
                        taken: next != pc + insn.length as u64,
                        mnemonic: &insn.mnemonic,
                        registers,
                    })
                    .expect("serializable Branch"),
                );
            }
            let mut events = Vec::new();
            for (id, address, length, configured, before) in watched {
                let after = live.trace.read_word(address, length).ok();
                let memory = decoded
                    .iter()
                    .flat_map(|insn| &insn.memory)
                    .filter(|access| access.overlaps(address, length));
                let read = memory.clone().any(|access| access.reads());
                let write = after.is_some_and(|after| after != before)
                    || memory.clone().any(|access| access.writes());
                let access = match configured {
                    WatchAccess::Read if read => Some("read"),
                    WatchAccess::Write | WatchAccess::ReadWrite if write => Some("write"),
                    WatchAccess::ReadWrite if read => Some("read"),
                    _ => None,
                };
                if access.is_some() {
                    events.push(Event::Breakpoint {
                        tid,
                        id,
                        address,
                        watch: Some(WatchHit {
                            length,
                            before: Some(before),
                            after,
                            access,
                        }),
                    });
                }
            }
            Ok(events)
        })
    }

    pub fn take_branches(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.branches)
    }

    pub fn finish_callback(&mut self, tid: i32, decision: Option<SignalDecision>) -> Result<()> {
        self.cancel_step(tid)?;
        self.callbacks.remove(&tid);
        self.suppress.remove(&tid);
        // A new signal interrupting a step still needs normal dispatch. Only
        // apply a callback decision to a delivery we have already reported.
        if self.handled_stops.contains(&tid)
            && let Some(number) = self.trace.threads.get(&tid).and_then(|t| t.stop).and_then(delivery_number)
        {
            match decision {
                Some(SignalDecision::DeliverAndResume) => {}
                Some(action) => {
                    self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
                    if action == SignalDecision::DiscardAndStayPaused {
                        self.paused.insert(tid);
                    }
                }
                None if self.default_delivery(tid, number) == Delivery::HoldProcess => {
                    self.hold_fault(tid)?;
                }
                None => { self.paused.insert(tid); }
            }
        }
        // Release a handled hit before waking script waiters or replying to MCP.
        // A new event encountered while stepping still needs normal dispatch.
        if !self.paused.contains(&tid) && !self.traced(tid)
            && let Some(stop) = self.trace.threads.get(&tid).and_then(|t| t.stop)
            && (self.handled_stops.contains(&tid) || matches!(stop, Stop::Interrupt | Stop::Step))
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
        for tid in self.steps.keys().copied().collect::<Vec<_>>() {
            self.cancel_step(tid)?;
        }
        if let Some(point) = self.temporary
            && matches!(point.trap, ReturnTrap::Scratch)
        {
            if self.trace.threads.contains_key(&point.tid) {
                self.trace
                    .stop_thread(point.tid, Instant::now() + DEADLINE)?;
            }
            self.clear_return_point(point)?;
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

#[derive(serde::Serialize)]
struct Branch<'a> {
    kind: &'a str,
    tid: i32,
    pc: String,
    #[serde(rename = "nextPc")]
    next_pc: String,
    taken: bool,
    mnemonic: &'a str,
    registers: std::collections::BTreeMap<String, String>,
}
