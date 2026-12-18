use super::*;
impl Live {
    pub(super) fn step(&mut self, tid: i32, args: &api::StepArgs) -> Result<api::StepResult> {
        if self.fatal_pending() { return Err(error("resolve the pending fatal signal before stepping")); }
        if !self.paused.contains(&tid) && !self.callbacks.contains(&tid) {
            return Err(error(
                "thread is not controlled by the debugger. Use await dbg.thread(tid).withPauseThis(async t => { await t.stepi(); }) in a script.",
            ));
        }
        let deadline = args.deadline.unwrap_or_else(|| Instant::now() + DEADLINE);
        if Instant::now() >= deadline { return Err(error("PAUSE_TIMEOUT")); }
        let mode = args.mode.as_str();
        let count = args.count.unwrap_or(1);
        if !(1..=10_000).contains(&count) {
            return Err(error("step count must be in 1..=10000"));
        }
        self.verify()?;
        self.identity(tid)?;
        let locked = args.locked;
        let all_stop = args.all_stop;
        let execute = |live: &mut Self| {
            if all_stop && !locked {
                // GDB restarts the inferior, including siblings held by the previous stop.
                for peer in live.tids().into_iter().filter(|other| *other != tid) {
                    live.continue_threads(Some(peer))?;
                }
            }
            if matches!(mode,"stepLine"|"nextLine"|"untilLine") || (all_stop && matches!(mode,"next"|"untilFrame")) {
                if live.has_steps() {return Err(error("Cannot start interactive stepping during a script step"))}
                let mut request=args.clone();
                if mode=="untilFrame" { request.mode="finish".into(); }
                request.deadline=Some(deadline);
                live.start_step(0,request)?;
                let result=(||loop {
                    if Instant::now()>=deadline {return Err(error("source step deadline exceeded"))}
                    if let Some(done)=live.poll_steps(&BTreeSet::new())?.pop() {
                        return done.error.map_or(Ok(()),|e|Err(error(e)))
                    }
                    if !locked && let Some(peer)=live.check_step_peers(tid,true)? {
                        return Err(error(format!("step interrupted by thread {peer}")))
                    }
                    live.wait_for_step(deadline)?;
                })();
                live.cancel_step(tid)?;
                return result
            }
            if mode == "step" {
                for _ in 0..count {
                    while !live.controlled_step(tid, deadline)? {}
                }
                return Ok(());
            }
            if matches!(mode, "until" | "untilFrame") {
                let target = args
                    .at
                    .map(|v| v.0)
                    .ok_or_else(|| error("expected address"))?;
                let frame_sp = (mode == "untilFrame")
                    .then(|| {
                        args.sp
                            .map(|v| v.0)
                            .ok_or_else(|| error("expected stack pointer"))
                    })
                    .transpose()?;
                return live.run_until(tid, target, frame_sp, None, locked, deadline);
            }
            if mode == "finish"
                && let Ok(rows) = live.frames_until(tid, 2, deadline)
                && let Some(caller) = rows.get(1)
                && caller.unwind_method.as_deref() == Some("cfi")
                && let Some(sp) = &caller.sp
            {
                return live.run_until(tid, caller.pc.0, Some(sp.0), None, locked, deadline);
            }
            use disassembly::Flow;
            if !matches!(mode, "next" | "call" | "branch" | "finish") {
                return Err(error("unknown step mode"));
            }
            let follow = args.follow.unwrap_or(false);
            let (decoder, width) = disassembly::decoder(regs::ARCH)?;
            let mut bytes = [0; 15];
            let mut remaining = count;
            loop {
                let (pc, sp) = live.step_position(tid)?;
                let got = live
                    .trace
                    .read_code_prefix(pc, &mut bytes[..width as usize])?;
                let decoded = decoder.disasm_count(&bytes[..got], pc, 1)?;
                let insn = decoded
                    .iter()
                    .next()
                    .ok_or_else(|| error("could not decode instruction"))?;
                let flow = disassembly::instruction_flow(regs::ARCH, insn.id());
                if (mode == "branch" && flow.is_branch())
                    || (mode == "call" && flow == Flow::Call && !follow)
                {
                    remaining -= 1;
                    if remaining == 0 {
                        return Ok(());
                    }
                }
                if matches!(mode, "next" | "finish") && flow == Flow::Call {
                    let return_pc = pc + insn.bytes().len() as u64;
                    let call = (mode == "next" && args.scratchpad).then_some(pc);
                    live.run_until(tid, return_pc, Some(sp), call, locked, deadline)?;
                } else if !live.controlled_step(tid, deadline)? {
                    continue;
                }
                if mode == "finish" && flow == Flow::Return {
                    return Ok(());
                }
                if mode == "next" || (mode == "call" && follow && flow == Flow::Call) {
                    remaining -= 1;
                    if remaining == 0 {
                        return Ok(());
                    }
                }
            }
        };
        let result = if locked && !all_stop {
            self.with_frozen_until(deadline, execute)
        } else {
            if locked {
                self.pause(None)?;
            }
            execute(self)
        };
        // Even an interrupted or timed-out GDB command must leave the inferior
        // stopped. Script thread control instead preserves sibling ownership.
        if all_stop && !self.trace.threads.is_empty() {
            if self.trace.threads.len() > 1 || !self.trace.threads.contains_key(&tid) {
                self.trace.freeze(Instant::now() + DEADLINE)?;
            }
            let peer = self.check_step_peers(tid, false);
            self.paused.extend(self.trace.threads.keys().copied());
            let event = match peer? {
                Some(peer) => Some(peer),
                None if result.is_err() && self.new_step_event(tid)? => Some(tid),
                None => None,
            };
            if let Some(stopped) = event
                && self.temporary.is_none()
                && !self.callbacks.contains(&stopped)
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

    pub(super) fn run_until(
        &mut self,
        tid: i32,
        target: u64,
        sp: Option<u64>,
        mut call: Option<u64>,
        locked: bool,
        deadline: Instant,
    ) -> Result<()> {
        let mut fast = !self.traced(tid) && !self.suppress.contains(&tid);
        loop {
            let (pc, current_sp) = self.step_position(tid)?;
            if pc == target && sp.is_none_or(|sp| current_sp == sp) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(error("step deadline reached"));
            }
            // Step off existing stops and recursive hits before rearming.
            let can_resume = match self.trace.threads.get(&tid).and_then(|t| t.stop) {
                Some(Stop::Step | Stop::Interrupt | Stop::ExecBoundary) => true,
                Some(Stop::Syscall) => self.handled_stops.contains(&tid),
                _ => false,
            };
            if fast && pc != target && can_resume {
                // Stepping off a user breakpoint may already have executed the call.
                let step_call = call.take().map(|at| pc == at);
                fast = self.continue_to(tid, target, sp, step_call, locked, deadline)?;
                continue;
            }
            if !fast && (self.trace.syscall_all || self.trace.syscall_threads.contains(&tid)) {
                // PTRACE_SINGLESTEP cannot deliver paired syscall stops.
                return Err(error(
                    "cannot preserve syscall capture without a temporary breakpoint; free a slot and disable instruction tracing or breakpoint suppression",
                ));
            }
            self.controlled_step(tid, deadline)?;
        }
    }

    /// Prefer thread-local slots. For a known return (not an arbitrary until
    /// address), frozen siblings also allow a temporary private code patch.
    pub(super) fn continue_to(
        &mut self,
        tid: i32,
        target: u64,
        sp: Option<u64>,
        step_call: Option<bool>,
        locked: bool,
        deadline: Instant,
    ) -> Result<bool> {
        if self.temporary.is_some() {
            return Err(error(
                "previous temporary breakpoint cleanup is still pending",
            ));
        }
        let mut slots: Vec<_> = self
            .slots(tid)
            .into_iter()
            .map(|(_, point)| Some((point.address, point.kind)))
            .collect();
        if slots.contains(&Some((target, Kind::Hardware))) {
            return Ok(false);
        }
        let mut point = ReturnPoint {
            tid,
            identity: self.identity(tid)?,
            target,
            trap: ReturnTrap::Hardware(slots.len()),
        };
        slots.push(Some((target, Kind::Hardware)));
        self.programmed.remove(&tid);
        self.temporary = Some(point);
        if breakpoint::session_program(tid, &slots).is_err() {
            // A failed bank update may have disabled previously active slots.
            self.program(tid)?;
            self.temporary = None;
            let Some(sp) = sp else { return Ok(false) };
            if let Some(step_call) = step_call {
                return self.scratch_next(point, step_call, sp, locked, deadline);
            }
            return self.with_frozen_until(deadline, |live| {
                if !live.trace.patch_return(target)? {
                    return Ok(false);
                }
                point.trap = ReturnTrap::Software;
                live.temporary = Some(point);
                live.run_to_point(point, true, deadline)
            });
        }
        self.run_to_point(point, locked, deadline)
    }

    pub(super) fn run_to_point(
        &mut self,
        point: ReturnPoint,
        locked: bool,
        deadline: Instant,
    ) -> Result<bool> {
        let tid = point.tid;
        self.handled_stops.remove(&tid);
        let result = self.wait_for_return_stop(tid, locked, deadline);
        if self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|t| t.stop.is_none())
        {
            self.trace.stop_thread(tid, Instant::now() + DEADLINE)?;
        }
        let hit = self.clear_return_point(point)?;
        result?;
        if hit {
            Ok(true)
        } else {
            Err(error(
                "step interrupted by a signal, breakpoint or target event",
            ))
        }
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

    pub(super) fn wait_for_return_stop(
        &mut self,
        tid: i32,
        locked: bool,
        deadline: Instant,
    ) -> Result<()> {
        loop {
            if Instant::now() >= deadline {
                return Err(error("step deadline reached"));
            }
            // Preserve the temporary slot and use PTRACE_SYSCALL when appropriate.
            self.trace.resume(tid)?;
            loop {
                self.trace.poll()?;
                self.trace.detach_foreign_children()?;
                if !locked && let Some(peer) = self.check_step_peers(tid, true)? {
                    return Err(error(format!("step interrupted by thread {peer}")));
                }
                if self
                    .trace
                    .threads
                    .get(&tid)
                    .is_none_or(|t| t.stop.is_some())
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(error("step deadline reached"));
                }
                self.trace.wait_for_change(deadline)?;
            }
            match self.trace.threads.get(&tid).and_then(|t| t.stop) {
                Some(Stop::Event(libc::PTRACE_EVENT_CLONE)) => continue,
                Some(Stop::Syscall) if self.filtered_syscall(tid)? => continue,
                Some(Stop::Syscall) => return Err(error("step interrupted by a syscall catch")),
                _ => return Ok(()),
            }
        }
    }

    pub(super) fn new_step_event(&mut self, tid: i32) -> Result<bool> {
        if self.handled_stops.contains(&tid) {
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
                self.handled_stops.insert(tid);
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
                if peer == tid || self.paused.contains(&peer) || self.callbacks.contains(&peer) {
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
            if !running || self.traced(peer) {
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

    pub(super) fn clear_return_point(&mut self, point: ReturnPoint) -> Result<bool> {
        let ReturnPoint {
            tid,
            identity,
            target,
            trap,
        } = point;
        let same_thread = self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|t| t.identity == identity)
            && !self.trace.exec_observed();
        if matches!(trap, ReturnTrap::Scratch) {
            let hit = same_thread && self.restore_scratch_return(tid)?;
            self.trace.redirected = None;
            self.temporary = None;
            return Ok(hit);
        }
        let ReturnTrap::Hardware(slot) = trap else {
            let hit = same_thread
                && matches!(self.trace.threads.get(&tid).and_then(|t|t.stop), Some(Stop::Software { address }) if address == target);
            if hit {
                crate::software_breakpoint::set_pc(tid, target)?;
            }
            self.trace
                .remove_return_trap(target, Instant::now() + DEADLINE)?;
            self.temporary = None;
            if hit {
                self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
            }
            return Ok(hit);
        };
        if !same_thread {
            self.temporary = None;
            return Ok(false);
        }
        self.program(tid)?;
        self.temporary = None;
        if let Some(Stop::Breakpoint { slots, address }) =
            self.trace.threads.get(&tid).and_then(|t| t.stop)
        {
            let ours = if cfg!(target_arch = "x86_64") {
                slots == 1 << slot
            } else {
                address == Some(target)
            };
            if ours && self.step_position(tid)?.0 == target {
                self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
                return Ok(true);
            }
        }
        Ok(false)
    }

    // False means that a suppressed breakpoint still has to be stepped over.
    pub(super) fn controlled_step(&mut self, tid: i32, deadline: Instant) -> Result<bool> {
        let stop = self.trace.threads.get(&tid).and_then(|t| t.stop);
        match stop {
            Some(Stop::Software { address, .. }) => {
                self.with_frozen_until(deadline, |live| {
                    live.trace.step_software(tid, address, deadline)
                })?;
            }
            Some(Stop::Breakpoint { .. }) => {
                breakpoint::disarm(tid)?;
                let stepped = self.trace.step_one(tid, deadline);
                if self
                    .trace
                    .threads
                    .get(&tid)
                    .is_some_and(|thread| thread.stop.is_some())
                {
                    self.program(tid)?;
                }
                stepped?;
            }
            _ => {
                self.trace.step_one(tid, deadline)?;
            }
        }
        self.handled_stops.remove(&tid);
        if let Some(peer) = self.check_step_peers(tid, false)? {
            return Err(error(format!("step interrupted by thread {peer}")));
        }
        if self.suppress.contains(&tid)
            && matches!(
                self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                Some(Stop::Software { .. } | Stop::Breakpoint { .. })
            )
        {
            return Ok(false);
        }
        if !matches!(
            self.trace.threads.get(&tid).and_then(|thread| thread.stop),
            Some(Stop::Step | Stop::Interrupt)
        ) {
            return Err(error(
                "step interrupted by a signal, breakpoint or target exit",
            ));
        }
        Ok(true)
    }

    pub(super) fn coredump(
        &mut self,
        path: &Path,
        kind: &str,
        state_dir: &Path,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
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
        self.with_frozen(|live| {
            live.trace.rewind_software_stops()?;
            let dump = coredump::prepare_with_trace(
                live.pid,
                mode,
                options,
                state_dir,
                &|| cancelled.load(std::sync::atomic::Ordering::Relaxed),
                || {},
                Some((&mut live.trace, None)),
            )?;
            let mut temp = tempfile::NamedTempFile::new_in(
                path.parent()
                    .ok_or_else(|| error("missing output directory"))?,
            )?;
            temp.write_all(&dump.header)?;
            io::copy(&mut File::open(dump.payload.path())?, &mut temp)?;
            temp.persist_noclobber(path)?;
            Ok(())
        })
    }
}
