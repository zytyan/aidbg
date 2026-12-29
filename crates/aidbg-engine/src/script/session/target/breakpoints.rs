use super::*;
impl Live {
    pub fn pause(&mut self, tid: Option<i32>) -> Result<Vec<i32>> {
        self.verify()?;
        match tid {
            Some(tid) => self.trace.stop_thread(tid, Instant::now() + DEADLINE)?,
            None => self.trace.freeze(Instant::now() + DEADLINE)?,
        }
        let tids = self.original_tids(tid);
        for &id in &tids { self.hold(id,Hold::Debugger); }
        Ok(tids)
    }

    pub(super) fn slots(&self, tid: i32) -> Vec<(u32, Point)> {
        let Some(thread) = self.trace.threads.get(&tid) else {
            return vec![];
        };
        let identity = thread.identity;
        let mut slots=self.points
            .iter()
            .filter(|(_, point)| {
                point.active
                    && point.kind != Kind::Software
                    && point.thread.is_none_or(|thread| thread == (tid, identity))
                    && self.c_group.as_ref().is_none_or(|g|g.programs(point.address,(tid,identity)))
            })
            .map(|(&id, &point)| (id, point))
            .collect();
        self.c_return_slots(tid,identity,&mut slots);
        slots
    }

    pub fn program(&mut self, tid: i32) -> Result<()> {
        let mut slots: Vec<_> = self
            .slots(tid)
            .into_iter()
            .map(|(_, point)| Some((point.address, point.kind)))
            .collect();
        // A user breakpoint can be edited by another command while this thread
        // is running to a private return point. Preserve its hardware slot.
        let task = self.steps.get_mut(&tid);
        let mut extra = task.and_then(|task| task.hardware_slots());
        let base=slots.len();
        if let Some((_, addresses, guards)) = &extra {
            slots.extend(addresses.iter().chain(guards.iter()).map(|&pc|Some((pc,Kind::Hardware))));
        }
        #[cfg(test)]
        if self.cleanup.fail_program > 0 {
            self.cleanup.fail_program -= 1;
            return Err(error("injected hardware programming failure"));
        }
        breakpoint::session_program(tid, &slots)?;
        if let Some((slot, _, _)) = extra.take() { *slot = base; }
        self.programmed.insert(tid, self.identity(tid)?);
        Ok(())
    }

    // The logical layout has already been rolled back. Mark each affected
    // incarnation dirty BEFORE freezing, since even the freeze can fail.
    pub(super) fn queue_hardware_restore(&mut self, selected: Option<(i32, u64)>) {
        if let Some(key) = selected {
            self.cleanup.hardware.insert(key);
        } else {
            self.cleanup.hardware.extend(self.trace.threads.iter().map(|(&tid, t)| (tid, t.identity)));
        }
    }

    pub(super) fn restore_hardware(&mut self) -> Result<()> {
        if self.cleanup.hardware.is_empty() { return Ok(()); }
        if self.trace.exec_observed() {
            self.cleanup.hardware.clear();
            return Ok(());
        }
        let mut failures = Vec::new();
        for (tid, identity) in self.cleanup.hardware.iter().copied().collect::<Vec<_>>() {
            if self.identity(tid).ok() != Some(identity) {
                self.cleanup.hardware.remove(&(tid, identity));
                continue;
            }
            let result = if self.thread_running(tid) {
                // Don't block unrelated event dispatch. Reprogram at the stop.
                self.trace.request_stops_in(tid, tid)
            } else {
                self.program(tid).map(|()| { self.cleanup.hardware.remove(&(tid, identity)); })
            };
            if let Err(e) = result {
                self.programmed.remove(&tid);
                failures.push(format!("thread {tid}: {e}"));
            }
        }
        if failures.is_empty() { Ok(()) }
        else { Err(error(format!("hardware rollback pending, retrying automatically ({})", failures.join(", ")))) }
    }

    pub fn track_stop(&mut self, tid: i32, sequence: u64) {
        if let Some(t) = self.trace.threads.get_mut(&tid) && t.control.paused() {
            t.control.sequences.insert(sequence);
        }
    }

    pub fn holds_stop(&self, tid: i32, sequence: u64) -> bool {
        self.trace.threads.get(&tid).is_some_and(|t| t.control.paused() && t.control.sequences.contains(&sequence))
    }

    pub(super) fn pending_signal(&self, tid: i32) -> bool {
        matches!(
            self.trace.threads.get(&tid).and_then(|thread| thread.stop),
            Some(Stop::Delivery(_) | Stop::UnnamedDelivery(_))
        )
    }

    pub fn pending_signal_snapshot(&self, tid: i32) -> Option<(u64, i32, String)> {
        if !self.paused(tid) || self.owns_event_stop(tid) {
            return None;
        }
        let number = delivery_number(self.trace.threads.get(&tid)?.stop?)?;
        let sequence = *self.trace.threads.get(&tid)?.control.sequences.last()?;
        let name = Signal::try_from(number).map_or_else(|_| format!("SIG{number}"), |s| s.to_string());
        Some((sequence, number, name))
    }

    pub fn decide_signal(&mut self, tid: i32, sequence: Option<u64>, decision: SignalDecision) -> Result<()> {
        if !self.paused(tid)
            || self.owns_event_stop(tid)
            || !self.pending_signal(tid)
            || sequence.is_some_and(|sequence| !self.holds_stop(tid, sequence))
        {
            return Err(error("this signal stop is no longer pending"));
        }
        let held = self.fatal_stops.remove(&tid);
        let original = self.trace.threads[&tid].stop;
        // Invalidate every handle to this delivery together, even if a different
        // fatal stop delays the actual resume. A failed decision remains retryable.
        let sequences = std::mem::take(&mut self.trace.threads.get_mut(&tid).unwrap().control.sequences);
        if decision != SignalDecision::DeliverAndResume {
            self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
        }
        if decision != SignalDecision::DiscardAndStayPaused {
            if let Err(issue) = self.resume(tid) {
                if let Some(thread) = self.trace.threads.get_mut(&tid) {
                    thread.stop = original;
                }
                if let Some(identity) = held { self.fatal_stops.insert(tid, identity); }
                if let Some(t) = self.trace.threads.get_mut(&tid) { t.control.sequences = sequences; }
                return Err(issue);
            }
            self.unhold(tid);
        }
        if !self.fatal_pending() { self.freeze_error = None; }
        Ok(())
    }

    pub(in crate::script::session) fn resume(&mut self, tid: i32) -> Result<()> {
        if self.fatal_pending() { return Ok(()); }
        if self.recovering_thread(tid) { return Err(error("Thread is waiting for debugger cleanup")); }
        let Some(thread) = self.trace.threads.get(&tid) else {
            return Err(error("thread no longer exists"));
        };
        let Some(stop) = thread.stop else {
            return Ok(());
        };
        let identity = thread.identity;
        if self.programmed.get(&tid) != Some(&identity)
            && self
                .points
                .values()
                .any(|p| p.kind != Kind::Software
                    && p.thread.is_none_or(|scope|scope==(tid,identity))
                    && self.c_group.as_ref().is_none_or(|g|g.programs(p.address,(tid,identity))))
        {
            self.program(tid)?;
        }
        match stop {
            Stop::Software { address, .. } => {
                self.with_frozen(|live| {
                    live.trace
                        .step_software(tid, address, Instant::now() + DEADLINE)?;
                    Ok(())
                })?;
                if !matches!(
                    self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                    Some(Stop::Step | Stop::Interrupt)
                ) {
                    self.advanced(tid);
                    return Ok(());
                }
            }
            Stop::Breakpoint { .. } => {
                if cfg!(target_arch = "aarch64") {
                    breakpoint::disarm(tid)?;
                    let stepped = self.trace.step_one(tid, Instant::now() + DEADLINE);
                    if self
                        .trace
                        .threads
                        .get(&tid)
                        .is_some_and(|thread| thread.stop.is_some())
                    {
                        self.program(tid)?;
                    }
                    if !matches!(stepped?, Some(Stop::Step | Stop::Interrupt)) {
                        self.advanced(tid);
                        return Ok(());
                    }
                } else {
                    let pc = regs::read(tid)?.stack.get(regs::PC)?;
                    breakpoint::session_prepare_resume(
                        tid,
                        self.slots(tid)
                            .iter()
                            .any(|(_, p)| p.kind == Kind::Hardware && p.address == pc),
                    )?;
                }
            }
            _ => {}
        }
        self.trace.resume(tid)?;
        self.advanced(tid);
        Ok(())
    }

    pub fn continue_threads(&mut self, tid: Option<i32>) -> Result<()> {
        if self.fatal_pending() {
            return Err(error("Cannot continue with a pending fatal signal. Inspect t.pendingSignal() and decide how to handle it."));
        }
        if let Some(tid) = tid {
            self.identity(tid)?;
        }
        for tid in self.original_tids(tid) {
            if !self.paused(tid)
                || self.trace.threads[&tid].control.scope.is_some()
                || self.owns_event_stop(tid)
                || self.pending_signal(tid)
            {
                continue;
            }
            self.resume(tid)?;
            self.unhold(tid);
        }
        Ok(())
    }

    // Debug registers are private to a thread. Keep only a small batch
    // interrupted while programming a lone probe. Real stops are dispatched
    // by the event loop, never resumed as part of this operation. New clones
    // stay stopped and get their slots from resume() before first execution.
    fn program_batches(&mut self) -> Result<()> {
        let deadline = Instant::now() + DEADLINE;
        let threads: Vec<_> = self.trace.threads.iter()
            .map(|(&tid,t)| (tid,t.identity,t.stop.is_none())).collect();
        // At most two batches in flight, covering at most half the group.
        // Put the next batch on its way to a stop while updating this one.
        let width = (threads.len()/4).clamp(1,4);
        let mut batches = threads.chunks(width).peekable();
        while let Some(batch) = batches.next() {
            if Instant::now() >= deadline { return Err(error("hardware breakpoint update timed out")); }
            self.trace.stop_batch(batch[0].0, batch[batch.len()-1].0, deadline)?;
            if let Some(next) = batches.peek() {
                self.trace.request_stops_in(next[0].0,next[next.len()-1].0)?;
            }
            for &(tid,identity,running) in batch {
                if self.identity(tid).ok()!=Some(identity) { continue; }
                if matches!(self.trace.threads[&tid].stop,Some(Stop::Event(libc::PTRACE_EVENT_EXEC))) {
                    return Err(error("target changed during hardware breakpoint update"));
                }
                self.program(tid)?;
                if running { self.release_interrupt(tid,identity,false)?; }
            }
        }
        Ok(())
    }

    pub(super) fn update_point(&mut self, id: u32, point: Option<Point>) -> Result<()> {
        if point.is_none_or(|p|!p.active) && let Some(old)=self.points.get(&id).copied()
            && old.kind==Kind::Software && old.active
            && !self.step_sites.contains_key(&old.address) {
            self.verify()?;
            if self.trace.remove_stopped_site(old.address)? {
                if let Some(p)=point {self.points.insert(id,p);} else {self.points.remove(&id);}
                return Ok(())
            }
        }
        let affected = self.points.get(&id).copied().or(point)
            .ok_or_else(|| error("breakpoint no longer exists"))?;
        let hardware = affected.kind != Kind::Software;
        let selected = affected.thread.filter(|_| hardware);
        // Multiple sites, live steps and shared slot layouts keep their
        // original atomic update and rollback under a single freeze.
        if hardware && selected.is_none() && !affected.native_gdb && self.steps.is_empty()
            && self.cleanup_deadline().is_none()
            && self.points.keys().all(|&other| other==id)
            && self.trace.threads.len()>=4 && self.trace.threads.values().all(|t|!t.newborn)
            && !self.trace.exec_observed() && !self.trace.awaiting_fork()
            && self.trace.threads.values().any(|t|t.stop.is_none()) {
            self.verify()?;
            let held = self.stopped_before();
            let previous = self.points.remove(&id);
            if let Some(p) = point { self.points.insert(id,p); }
            if let Err(issue) = self.program_batches() {
                self.points.remove(&id);
                if let Some(p) = previous { self.points.insert(id,p); }
                self.queue_hardware_restore(None);
                let rollback = self.with_frozen(Self::restore_hardware);
                let cleanup = self.restore_temporary_stops(&held);
                if let Err(e) = rollback.and(cleanup) {
                    return Err(error(format!("{issue}. Rollback failed: {e}")));
                }
                return Err(issue);
            }
            return Ok(());
        }
        let apply = |live: &mut Self| {
            // The selected thread may exit before the interrupt is collected.
            // Its registers died with it, so only retire the logical probe.
            if let Some((tid,identity)) = selected && live.identity(tid).ok()!=Some(identity) {
                if point.is_some_and(|p|p.active) { return Err(error("breakpoint thread no longer exists")); }
                if let Some(p)=point { live.points.insert(id,p); } else { live.points.remove(&id); }
                return Ok(());
            }
            let previous = live.points.remove(&id);
            if let Some(point) = point { live.points.insert(id, point); }
            let update = if affected.kind == Kind::Software {
                let old = previous.is_some_and(|p| p.active);
                let new = point.is_some_and(|p| p.active);
                if old == new || live.step_sites.contains_key(&affected.address) { Ok(()) } else if new {
                    live.trace.patch(affected.address)
                } else {
                    live.trace.rewind_software_stops().and_then(|()|live.trace.unpatch(affected.address)).map(|()| {
                    for thread in live.trace.threads.values_mut() {
                        if matches!(thread.stop, Some(Stop::Software { address, .. }) if address == affected.address) {
                            thread.stop = Some(Stop::Interrupt);
                        }
                    }
                    })
                }
            } else {
                live.original_tids(selected.map(|(tid,_)|tid)).into_iter().try_for_each(|tid| live.program(tid))
            };
            if let Err(err) = update {
                live.points.remove(&id);
                if let Some(previous) = previous { live.points.insert(id, previous); }
                if hardware {
                    live.queue_hardware_restore(selected);
                    if let Err(rollback) = live.restore_hardware() {
                        return Err(error(format!("{err}. Rollback failed: {rollback}")));
                    }
                }
                return Err(err);
            }
            Ok(())
        };
        match selected {
            Some((tid,identity)) => {
                self.verify()?;
                if self.identity(tid).ok()!=Some(identity) || !self.thread_running(tid) {
                    return apply(self);
                }
                self.trace.stop_batch(tid,tid,Instant::now()+DEADLINE)?;
                let result = apply(self);
                self.release_interrupt(tid,identity,false)?;
                result
            }
            None => self.with_frozen(apply),
        }
    }

    pub(super) fn change_group(&mut self,owner:u32,remove:bool,enable:bool)->Result<()> {
        let sites:Vec<_>=self.points.iter().filter(|(_,p)|p.owner==owner).map(|(&id,&p)|(id,p)).collect();
        if sites.is_empty(){return Err(error("breakpoint no longer exists"))}
        if enable && sites.iter().any(|(_,p)|!p.active && p.kind==Kind::Software &&
            self.points.values().any(|q|q.active && q.kind==Kind::Software && q.address==p.address)) {
            return Err(error("a software breakpoint is already installed at this address"))
        }
        let apply=|live:&mut Self| {
            for (index,&(id,point)) in sites.iter().enumerate() {
                if let Err(issue)=live.update_point(id,(!remove).then_some(Point{active:enable,..point})) {
                    let mut cleanup=Ok(());
                    for &(id,previous) in sites[..index].iter().rev() {
                        cleanup=cleanup.and(live.update_point(id,Some(previous)));
                    }
                    cleanup?;
                    return Err(issue)
                }
            }
            Ok(())
        };
        if sites.len()==1 {apply(self)} else {self.with_frozen(apply)}?;
        if remove {
            for (id, _) in sites { self.watch_values.remove(&id); }
        }
        Ok(())
    }

    pub(super) fn refresh_pending_points(&mut self) -> Result<()> {
        for id in self.pending_points.keys().copied().collect::<Vec<_>>() {
            self.refresh_pending_point(id)?;
        }
        Ok(())
    }

    pub(super) fn refresh_pending_point(&mut self, id: u32) -> Result<()> {
        let pending = &self.pending_points[&id];
        if !pending.enabled {
            return Ok(());
        }
        if let Some(site) = &pending.site {
            if site.still_mapped(&self.root)? {
                return Ok(());
            }
            self.update_point(id, None)?;
            self.pending_points.get_mut(&id).unwrap().site = None;
        }
        let pending = &self.pending_points[&id];
        let resolved = symbols::unique_breakpoint_location(
            self.pid,
            &self.root,
            pending.module.as_deref(),
            &pending.name,
            None,
            0,
            true,
            &[],
        );
        let (address, Some(site)) = (match resolved {
            Ok(location) => location,
            Err(issue)
                if issue
                    .downcast_ref::<aidbg_model::ModelError>()
                    .is_some_and(|d| matches!(d.code.as_deref(), Some("SYMBOL_NOT_FOUND" | "AMBIGUOUS_SYMBOL"))) =>
            {
                return Ok(());
            }
            Err(issue) => return Err(error(format!("resolve symbol in loaded mappings: {issue}"))),
        }) else {
            return Ok(());
        };
        if self.loader_hook != Some(address)
            && !self.points.values().any(|point| {
                point.active && point.kind == Kind::Software && point.address == address
            })
        {
            let temporary = pending.temporary;
            // A concurrent dlclose may have reused the address while the
            // symbol was being resolved. Validate the owner under the freeze.
            self.with_frozen(|live| {
                if !site.still_mapped(&live.root)? { return Ok(()) }
                live.add_point(
                    id,
                    "software_breakpoint",
                    address,
                    &api::AddPointArgs { temporary, ..Default::default() },
                )
                .map_err(|issue| error(format!("patch symbol at {}: {issue}", hex(address))))?;
                live.pending_points.get_mut(&id).unwrap().site = Some(site);
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn register_pending_point(
        &mut self,
        id: u32,
        name: &str,
        module: Option<String>,
        temporary: bool,
    ) -> Result<()> {
        let had_loader_hook = self.loader_hook.is_some();
        let symbol = module.as_ref().map_or_else(
            || format!("{name:?}"),
            |module| format!("{module:?}!{name:?}"),
        );
        // Loader and symbol lookup can touch many ELF images. Each patch
        // already owns a short freeze and checks its mapping before writing.
        self.pending_points.insert(id, PendingPoint{
            temporary,hits:0,name:name.to_owned(),module,site:None,enabled:true,
        });
        let mut operation = "install loader hook";
        let mut rollback = Ok(());
        let result=self.install_loader_hook().and_then(|()|{
            operation = "bind pending breakpoint";
            self.refresh_pending_point(id)?;
            operation = "verify target after binding";
            self.trace.poll()?;
            self.verify()
        });
        if let Err(issue) = result {
            let state = if self.verify().is_err() {
                self.pending_points.remove(&id);
                self.points.remove(&id);
                if self.trace.threads.is_empty() || self.trace.exit.is_some() {
                    "target exited"
                } else {
                    "target process no longer exists"
                }
            } else {
                if self.pending_points.contains_key(&id) {
                    rollback =
                        self.with_frozen(|live| live.remove_pending_site(id, had_loader_hook));
                }
                self.execution_state()
            };
            let mut message = format!(
                "pendingBreakpoint PID {} symbol {symbol}: {operation} failed ({state}): {issue}",
                self.pid
            );
            if let Err(cleanup) = rollback {
                message.push_str(&format!("; rollback failed: {cleanup}"));
            }
            return Err(error(message));
        }
        Ok(())
    }

    pub(super) fn remove_pending_point(&mut self, id: u32) -> Result<()> {
        // The loader trap is shared. Leaving it armed after the last removal
        // would keep stopping the process on unrelated dlopen/dlclose calls.
        if self.pending_points.len() == 1 && self.loader_hook.is_some() {
            self.with_frozen(|live| live.remove_pending_site(id, false))
        } else {
            self.remove_pending_site(id, true)
        }
    }

    fn remove_pending_site(&mut self, id: u32, keep_loader_hook: bool) -> Result<()> {
        if self.points.contains_key(&id) {
            self.update_point(id, None)?;
        }
        self.pending_points.remove(&id);
        if !keep_loader_hook && let Some(address) = self.loader_hook {
            self.trace.rewind_software_stops()?;
            self.trace.unpatch(address)?;
            for thread in self.trace.threads.values_mut() {
                if matches!(thread.stop, Some(Stop::Software { address: stopped_at, .. }) if stopped_at == address)
                {
                    thread.stop = Some(Stop::Interrupt);
                }
            }
            self.loader_hook = None;
        }
        Ok(())
    }

    pub(super) fn install_loader_hook(&mut self) -> Result<()> {
        if self.loader_hook.is_some() || self.pending_points.is_empty() {
            return Ok(());
        }
        // The GNU loader also exposes its hook before DT_DEBUG is populated.
        let address = self.loader_rendezvous().map(|(addr, _)| addr).or_else(|| {
            symbols::unique_breakpoint_location(
                self.pid,
                &self.root,
                None,
                "_dl_debug_state",
                None,
                0,
                true,
                &[],
            )
            .ok()
            .map(|(addr, _)| addr)
        });
        let Some(address) = address else {
            return Ok(());
        };
        self.with_frozen(|live| {
            live.trace.patch(address)?;
            live.loader_hook = Some(address);
            Ok(())
        })
    }

    pub(super) fn loader_rendezvous(&self) -> Option<(u64, u32)> {
        coredump::loader::rendezvous(&self.root, |at, bytes| self.trace.read_memory(at, bytes))
            .ok()
            .flatten()
    }

    pub(super) fn add_point(
        &mut self,
        id: u32,
        kind: &str,
        address: u64,
        args: &api::AddPointArgs,
    ) -> Result<()> {
        let kind = match kind {
            "software_breakpoint" => Kind::Software,
            "hardware_breakpoint" => Kind::Hardware,
            "hardware_watchpoint" => {
                let length = args.length.ok_or_else(|| error("missing length"))? as usize;
                if !matches!(length, 1 | 2 | 4 | 8) || !address.is_multiple_of(length as u64) {
                    return Err(error(
                        "watchpoint length must be 1, 2, 4 or 8 and address aligned to it",
                    ));
                }
                let access = match args.access.as_deref() {
                    Some("write") => WatchAccess::Write,
                    Some("read") if cfg!(target_arch = "aarch64") => {
                        WatchAccess::Read
                    }
                    Some("read") => {
                        return Err(crate::unsupported("x86 hardware cannot watch reads alone"));
                    }
                    Some("read_write") => WatchAccess::ReadWrite,
                    _ => return Err(error("invalid watchpoint access")),
                };
                Kind::Watch { length, access }
            }
            _ => return Err(error("unknown breakpoint type")),
        };
        if kind == Kind::Software
            && self
                .points
                .values()
                .any(|p| p.active && p.address == address && p.kind == kind)
        {
            return Err(error(
                "software breakpoint is already installed at this address",
            ));
        }
        let thread = args
            .tid
            .map(|tid| -> Result<_> { Ok((tid, self.identity(tid)?)) })
            .transpose()?;
        let point = Point {
            owner:if args.id==0 {id} else {args.id},
            native_gdb: args.native_gdb,
            temporary: args.temporary,
            kind,
            address,
            thread,
            active: true,
            hits: 0,
        };
        self.update_point(id, Some(point))?;
        if let Kind::Watch { length, .. } = kind
            && let Ok(value) = self.trace.read_word(address, length)
        {
            self.watch_values.insert(id, value);
        }
        Ok(())
    }

    pub fn drain_io(&mut self) -> Result<()> {
        if let Some(stdio) = &mut self.trace.stdio {
            stdio.drain()?;
        }
        Ok(())
    }

    pub fn tick(&mut self) -> Result<Vec<Event>> {
        self.trace.poll()?;
        if self.poll_call()? { return Ok(Vec::new()); }
        if self.has_steps() && (self.trace.exec_observed() || self.trace.awaiting_fork()
            || self.steps.keys().any(|tid| !self.trace.threads.contains_key(tid)))
        {
            // Finish pending steps before replacing the target.
            return Ok(Vec::new());
        }
        if self.cleanup_deadline().is_some_and(|at| at <= Instant::now()) {
            // Only the affected thread stays blocked. A retry must not
            // starve delivery of other threads' stops or detach this target.
            let _ = self.retry_cleanup();
        }
        if self.trace.awaiting_fork() {
            if let Some((pid, start, root, trace)) = self.trace.take_fork_child()? {
                let parent = self.pid;
                let old_threads = self.tids();
                let mut child = Self::new(pid, root, start, trace, false);
                child.auto_scratch = self.auto_scratch;
                child.hold(pid, Hold::Debugger);
                if let Some(io) = self.trace.take_output()? {
                    child.trace.watch_output(io)?;
                }
                child.dwarf = std::mem::take(&mut self.dwarf);
                if let Some(catch) = self.syscall_catches.get(&None).copied() {
                    child.syscall_catches.insert(None, catch);
                    child.trace.syscall_all = true;
                }
                child.pending_points = std::mem::take(&mut self.pending_points);
                for point in child.pending_points.values_mut() {
                    point.site = None;
                }
                self.close()?;
                *self = child;
                self.install_loader_hook()?;
                self.refresh_pending_points()?;
                return Ok(vec![Event::Fork {
                    parent,
                    old_threads,
                    tid: pid,
                }]);
            }
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        // A successful exec invalidates breakpoints and the scratch mapping.
        if self.trace.exec_observed() {
            self.trace.clear_patches();
            self.clear_c_syscalls();
            self.c_group=None;
            self.cleanup = Default::default();
            self.step_sites.clear();
            self.inline_stops.clear();
            self.runtime_probes = Default::default();
            self.syscall_entries.clear();
            self.fatal_stops.clear();
            self.freeze_error = None;
            self.points.clear();
            self.loader_hook = None;
            for pending in self.pending_points.values_mut() {
                pending.site = None;
            }
            self.programmed.clear();
            self.watch_values.clear();
            self.linked.clear();
            self.dwarf.clear();
            self.raw_snapshot = None;
            self.stack_images.get_mut().take();
            self.scratch = None;
            self.c_mapping = None;
            self.trace.return_sites = Default::default();
            for (&tid, thread) in &mut self.trace.threads {
                if matches!(thread.stop, Some(Stop::Event(libc::PTRACE_EVENT_EXEC))) {
                    thread.stop = Some(Stop::ExecBoundary);
                    thread.control = Default::default();
                    thread.control.hold = Some(Hold::Debugger);
                    events.push(Event::Exec {
                        tid,
                        executable: fs::read_link(self.root.join("exe")).ok(),
                    });
                }
            }
            self.install_loader_hook()?;
            self.refresh_pending_points()?;
        }
        self.trace.detach_foreign_children()?;
        // A vfork can invalidate software sites. Let the parent finish an
        // in-flight call and restore its registers before reporting the error.
        if self.trace.foreign_software && !self.calling() {
            return Err(error(
                "software breakpoints invalidated by a shared-address-space fork; detach and reattach",
            ));
        }
        self.syscall_entries
            .retain(|tid, _| self.trace.threads.contains_key(tid));
        self.syscall_catches
            .retain(|tid, _| tid.is_none_or(|tid| self.trace.threads.contains_key(&tid)));
        self.trace
            .syscall_threads
            .retain(|tid| self.trace.threads.contains_key(tid));
        let retired = self
            .trace
            .retired
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        for (tid, result) in retired {
            if tid != self.pid || !self.trace.threads.is_empty() {
                events.push(Event::Exit {
                    tid,
                    process: false,
                    result,
                });
            }
        }
        if self.trace.threads.is_empty() && !self.exit_reported {
            self.exit_reported = true;
            events.push(Event::Exit {
                tid: self.pid,
                process: true,
                result: self.trace.exit,
            });
        }
        self.refresh_faults();
        if self.fatal_pending() { return Ok(events); }
        for tid in self.tids() {
            if self.steps.contains_key(&tid) || self.owns_event_stop(tid) || self.recovering_thread(tid) {
                continue;
            }
            let Some(stop) = self.trace.threads.get(&tid).and_then(|thread| thread.stop) else {
                continue;
            };
            if let Some(number) = delivery_number(stop) && !self.handled(tid) {
                let action = self.delivery(tid, number);
                let observed=self.c_signal_owner(tid,number).is_some();
                if action == Delivery::Forward && !observed {
                    self.resume(tid)?;
                    continue;
                }
                self.trace.threads.get_mut(&tid).unwrap().control.handled = true;
                if observed{self.trace.threads.get_mut(&tid).unwrap().control.begin_event();}
                events.push(self.signal_event(tid, number));
                match action {
                    Delivery::HoldThread => { self.hold(tid,Hold::Signal); }
                    Delivery::HoldProcess => {
                        self.hold_fault(tid)?;
                        return Ok(events);
                    }
                    Delivery::Forward => (),
                }
                continue;
            }
            if matches!(stop, Stop::Software { address, .. } if Some(address) == self.loader_hook) {
                if self.loader_rendezvous().is_none_or(|(_, state)| state == 0) {
                    self.refresh_pending_points()?;
                }
                self.resume(tid)?;
                continue;
            }
            let mut internal=None;
            if !self.handled(tid) {
                let observed=self.trace.threads[&tid].observation.1;
                let identity = self.identity(tid)?;
                let mut handled = true;
                let mut new_events: Vec<_> = match stop {
                    Stop::Software { address, .. } => self
                        .points
                        .iter()
                        .filter(|(_, p)| {
                            p.active
                                && p.kind == Kind::Software
                                && p.address == address
                                && p.thread.is_none_or(|thread| thread == (tid, identity))
                        })
                        .map(|(&id, _)| Event::Breakpoint {
                            tid,
                            id,
                            address,
                            watch: None,
                        })
                        .collect(),
                    Stop::Breakpoint { slots, address, .. } => {
                        let (hits, stepped) = self.hardware_hits(tid, slots, address)?;
                        // A real signal or breakpoint can interrupt the ARM watch step.
                        handled = !stepped
                            || matches!(
                                self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                                Some(Stop::Step)
                            );
                        // The signal or breakpoint replacing the watch step has
                        // a different observation token. Dispatch it normally
                        // next tick, without claiming or resuming it here.
                        if !handled && self.c_group.is_some(){
                            self.c_watch_interrupted();
                            continue;
                        }
                        hits
                    }
                    Stop::Syscall if self.c_group.is_some()=>self.c_syscall_stop(tid,identity)?,
                    Stop::Syscall => {
                        let catches = [
                            self.syscall_catches.get(&Some(tid)),
                            self.syscall_catches.get(&None),
                        ];
                        crate::script::session::syscalls::read_stop(
                            tid,
                            &mut self.syscall_entries,
                            catches,
                        )?
                        .into_iter()
                        .map(|row| Event::Syscall {
                            tid,
                            row: Box::new(row),
                        })
                        .collect()
                    }
                    _ => Vec::new(),
                };
                if handled {
                    self.trace.threads.get_mut(&tid).unwrap().control.handled = true;
                    if self.c_group.is_some() && matches!(stop, Stop::Breakpoint{..}|Stop::Software{..}){
                        self.route_returns(tid,identity,&mut new_events);
                        // Software traps are process-wide. Filter after routing
                        // any shared return trap and before claiming the stop.
                        if let Some(g)=&self.c_group {
                            new_events.retain(|event|!matches!(event,Event::Breakpoint{address,..}
                                if !g.visible(*address,(tid,identity))));
                        }
                    }
                }
                if !new_events.is_empty() {
                    if matches!(stop, Stop::Software { .. }) {
                        self.trace.rewind_software_stops()?;
                    }
                    events.extend(new_events);
                    self.trace.threads.get_mut(&tid).unwrap().control.begin_event();
                    continue;
                }
                if self.c_group.is_some(){internal=Some(observed);}
            }
            if !self.paused(tid) && !self.recovering_thread(tid) {
                self.resume(tid)?;
                if let Some(observed)=internal{self.c_internal_stop(stop,observed);}
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::*;

    #[test]
    fn hardware_restore_failure_blocks_resume_until_reconciled() {
        use std::io::{Read, Write};
        let mut child = ready_child();
        let tid = child.id() as i32;
        let mut live = Live::attach(tid).unwrap();
        let identity = live.identity(tid).unwrap();
        let point = Point {
            owner: 1, native_gdb: false, temporary: false, kind: Kind::Hardware,
            address: 0x1000, thread: Some((tid, identity)), active: true, hits: 0,
        };
        live.cleanup.fail_program = 3;
        let err = live.update_point(1, Some(point)).unwrap_err().to_string();
        assert!(err.contains("Rollback failed"), "{err}, remaining failures {}, exec observed {}",
            live.cleanup.fail_program, live.trace.exec_observed());
        assert!(!live.points.contains_key(&1));
        assert!(live.resume(tid).is_err() && live.recovering_thread(tid));
        assert!(live.retry_cleanup().is_err());
        assert!(live.describe_status().contains("hardware rollback pending"));
        assert!(!live.thread_running(tid));
        live.retry_cleanup().unwrap();
        assert!(!live.recovering_thread(tid) && live.cleanup_deadline().is_none());
        assert!(live.paused(tid)); // original attach grant still belongs to the caller
        live.resume_initial().unwrap();
        assert!(live.thread_running(tid));
        live.close().unwrap();
        child.stdin.as_mut().unwrap().write_all(b"S").unwrap();
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let mut byte = [0];
        child.stdout.as_mut().unwrap().read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"S");
    }
}
