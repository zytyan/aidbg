// Script execution control is cooperative. Only a step over a patched instruction
// owns the code bytes exclusively. Never wait for a function to return in the
// host call that starts it.
use super::*;
use disassembly::Flow;
mod source_step;
mod probes;
mod escape;
pub(super) use probes::RuntimeProbes;
use source_step::{LinePlan,UntilPlan};

const STEP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
struct Destination {
    pc: u64,
    sp: Option<u64>,
    // Only next can request a scratch return. The call may already have run
    // while crossing the user breakpoint at its entry.
    call: Option<u64>,
}

pub(super) struct StepTask {
    id: u64,
    tid: i32,
    identity: u64,
    args: api::StepArgs,
    remaining: u64,
    destination: Option<Destination>,
    phase: StepPhase,
    line:Option<LinePlan>,
    until:Option<UntilPlan>,
    escape: Option<escape::Guard>,
    finish_frame: Option<source_step::FrameId>,
    deadline: Instant,
}

// The kernel can be awaited for exactly one of these reasons. Source
// plans and exception guards survive a change of execution phase.
#[derive(Clone, Copy)]
enum StepPhase {
    Ready,
    Instruction(Instruction),
    SyscallExit,
    Return(ReturnTrap),
}

impl StepPhase {
    fn trap(self) -> Option<ReturnTrap> {
        if let Self::Return(trap) = self { Some(trap) } else { None }
    }
}

#[derive(Clone, Copy)]
struct Instruction {
    exec_pc: Option<u64>,
    disarmed: bool,
    pc: Option<u64>,
}

impl StepTask {
    pub(super) fn hardware_slots(&mut self) -> Option<(&mut usize, &[u64], &[u64])> {
        let guards=self.escape.as_ref().map_or(&[][..],|g|g.hardware.as_slice());
        if let Some(plan)=&mut self.until {
            return Some((plan.hardware.as_mut()?,&plan.sites,guards))
        }
        match &mut self.phase {
            StepPhase::Return(ReturnTrap::Hardware(slot)) => Some((slot, std::slice::from_ref(&self.destination.as_ref()?.pc),guards)),
            _ => None,
        }
    }
}

impl Live {
    pub fn running_step(&self, tid: i32) -> bool {
        self.steps.get(&tid).is_some_and(|task| task.phase.trap().is_some() || task.until.as_ref().is_some_and(UntilPlan::armed))
            && self.trace.threads.get(&tid).is_some_and(|t| t.stop.is_none())
    }

    pub fn has_steps(&self) -> bool { !self.steps.is_empty() }

    pub fn discard_callback_signal(&mut self, tid: i32) -> Result<()> {
        if !self.in_callback(tid) || !self.handled(tid)
            || !self.pending_signal(tid) || self.steps.contains_key(&tid) {
            return Err(error("this signal stop is no longer pending"));
        }
        self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
        self.advanced(tid);
        Ok(())
    }

    // At function entry the frame-pointer chain still names the caller's
    // caller. Validate an actual call to this PC before trusting SP/LR.
    fn entry_return(&self,tid:i32)->Option<Destination> {
        let (pc,sp)=self.step_position(tid).ok()?;
        #[cfg(target_arch="x86_64")]
        {
            let ret=self.trace.read_word(sp,8).ok()?;
            let mut bytes=[0;5];
            if self.trace.read_code_prefix(ret.checked_sub(5)?,&mut bytes).ok()? != 5 || bytes[0]!=0xe8 {return None}
            let rel=i32::from_le_bytes(bytes[1..].try_into().ok()?);
            (ret.checked_add_signed(rel as i64)==Some(pc)).then_some(Destination{pc:ret,sp:Some(sp.checked_add(8)?),call:None})
        }
        #[cfg(target_arch="aarch64")]
        {
            let ret=nix::sys::ptrace::getregs(nix::unistd::Pid::from_raw(tid)).ok()?.regs[30];
            let site=ret.checked_sub(4)?;
            let mut bytes=[0;4];
            if self.trace.read_code_prefix(site,&mut bytes).ok()? != 4 {return None}
            let insn=u32::from_le_bytes(bytes);
            let rel=((insn << 6) as i32 >> 4) as i64;
            (insn>>26==0b100101 && site.checked_add_signed(rel)==Some(pc)).then_some(Destination{pc:ret,sp:Some(sp),call:None})
        }
    }

    pub fn start_step(&mut self, id: u64, args: api::StepArgs) -> Result<()> {
        self.require_idle_call()?;
        if self.fatal_pending() { return Err(error("resolve the pending fatal signal before stepping")); }
        let tid = args.tid;
        if !self.held(tid) {
            return Err(error("thread is not controlled by a callback"));
        }
        let delivering = args.mode == "deliver";
        if delivering {
            if !self.pending_signal(tid) || !self.in_callback(tid) || !self.handled(tid) {
                return Err(error("this signal stop is no longer pending"));
            }
        } else if self.pending_signal(tid) {
            return Err(error("Resolve the pending signal before stepping. Use hit.discardSignal() or await hit.deliverSignalAndStep(). A callback-end decision is deferred."));
        }
        if matches!(self.trace.threads.get(&tid).and_then(|t|t.stop),Some(Stop::Syscall))
            && !self.handled(tid) {
            return Err(error("Return from this callback to dispatch the next syscall catch"));
        }
        if self.recovering_thread(tid) { return Err(error("Thread is waiting for debugger cleanup")); }
        if self.steps.contains_key(&tid) {
            return Err(error("thread already has a pending step"));
        }
        self.verify()?;
        let identity = self.identity(tid)?;
        let mut remaining = args.count.unwrap_or(1);
        if !(1..=10_000).contains(&remaining) {
            return Err(error("step count must be in 1..=10000"));
        }
        let now = Instant::now();
        let deadline = args.deadline.unwrap_or(now + DEADLINE);
        if now >= deadline { return Err(error("PAUSE_TIMEOUT")); }
        let mut line=None;
        let mut until=None;
        let mut finish_frame=None;
        let destination = match args.mode.as_str() {
            "untilLine" if !args.locations.is_empty() => {
                until=Some(UntilPlan::new(self,&args,deadline)?);
                None
            }
            "untilLine" | "stepLine" | "nextLine" => {
                line=Some(LinePlan::new(self,tid,deadline)?);
                None
            }
            "until" => Some(Destination {
                pc: args.at.ok_or_else(|| error("expected address"))?.0, sp: None, call: None,
            }),
            // Only the return address and caller identity are needed. No
            // symbolization, locals or second unwind when installing guards.
            "finish" => self.step_frames(tid, deadline, 2).ok().and_then(|(frames,cfi)| {
                finish_frame=frames.get(1).copied();
                let frame=frames.first()?;
                cfi.then_some(Destination { pc:frame.caller, sp:Some(frame.caller_sp), call:None })
            }).or_else(||self.entry_return(tid)),
            "step" | "next" | "branch" | "call" | "deliver" => None,
            _ => return Err(error("unknown step mode")),
        };
        if destination.is_some() { remaining = 0; }
        // Commit delivery synchronously. Once accepted it cannot be undone,
        // even when JS drops the promise or the thread exits immediately.
        let phase = if delivering {
            self.trace.deliver_and_step(tid)?;
            self.advanced(tid);
            remaining = 0;
            StepPhase::Instruction(Instruction { exec_pc:None, disarmed:false, pc:None })
        } else { StepPhase::Ready };
        crate::audit::record(|| crate::audit::Event::Step{tid,step:id,state:"begin",mode:match args.mode.as_str(){
            "deliver"=>"deliverSignalAndStep",
            "stepLine"=>"step","nextLine"=>"next","untilLine"=>"until",
            "finish"=>"finish","until"=>"runToAddress","step"=>"stepi","next"=>"nexti","branch"=>"runToBranch",
            _ if args.follow==Some(true)=>"runToAndEnterCall", _=>"runToCall",
        },address:destination.as_ref().map(|d| d.pc)});
        let deadline = if args.all_stop { deadline } else { now + STEP_TIMEOUT };
        self.steps.insert(tid, StepTask {
            id, tid, identity, line, until, escape: None, finish_frame, args, remaining, destination, phase,
            deadline,
        });
        Ok(())
    }

    // A step still owns its stop when it resolves or rejects. Its JS callback
    // can inspect the result before handing the thread back to normal dispatch.
    pub fn poll_steps(&mut self, signals: &BTreeSet<i32>) -> Result<Vec<StepCompletion>> {
        self.trace.poll()?;
        self.trace.detach_foreign_children()?;
        let mut completed = Vec::new();
        for tid in self.steps.keys().copied().collect::<Vec<_>>() {
            let mut task = self.steps.remove(&tid).unwrap();
            let outcome = self.advance_step(&mut task, signals);
            if matches!(outcome, Ok(false)) {
                self.steps.insert(tid, task);
                continue;
            }
            let id = task.id;
            let cleanup = self.finish_step(task);
            let issue = cleanup.err().or_else(|| outcome.err()).map(|err| err.to_string());
            crate::audit::record(|| crate::audit::Event::Step{tid,step:id,state:if issue.is_some() {"failed"} else {"completed"},mode:"end",address:None});
            completed.push(StepCompletion { id, error: issue });
        }
        Ok(completed)
    }

    pub fn cancel_step(&mut self, tid: i32) -> Result<()> {
        if let Some(task) = self.steps.remove(&tid) {
            crate::audit::record(|| crate::audit::Event::Step{tid,step:task.id,state:"cancelled",mode:"end",address:None});
            self.finish_step(task)?;
        }
        Ok(())
    }

    fn finish_step(&mut self, mut task: StepTask) -> Result<()> {
        let key = (task.tid,task.identity);
        if let Err(e) = self.end_step(&mut task) {
            crate::audit::record(||crate::audit::Event::Step{tid:task.tid,step:task.id,state:"cleanup_pending",mode:"end",address:None});
            self.cleanup.tasks.insert(key,task);
            return Err(e)
        }
        Ok(())
    }

    pub(super) fn retry_step_cleanup(&mut self) -> Result<()> {
        let ready: Vec<_> = self.cleanup.tasks.keys().copied().filter(|&(tid,identity)|
            self.trace.threads.get(&tid).is_none_or(|t| t.identity != identity || t.stop.is_some())
        ).collect();
        let mut result = Ok(());
        for key in ready {
            let task = self.cleanup.tasks.remove(&key).unwrap();
            let id = task.id;
            if let Err(e) = self.finish_step(task) {
                result = Err(e);
                continue;
            }
            crate::audit::record(||crate::audit::Event::Step{tid:key.0,step:id,state:"cleanup_complete",mode:"end",address:None});
        }
        result.and(self.retire_step_sites())
    }

    fn end_step(&mut self, task: &mut StepTask) -> Result<()> {
        #[cfg(test)]
        if std::mem::take(&mut self.cleanup.fail_next) { return Err(error("injected cleanup failure")); }
        let result = (|| {
            let tid = task.tid;
            if self.identity(tid).ok() == Some(task.identity) && !self.trace.exec_observed() {
                if self.trace.threads[&tid].stop.is_none()
                    && let Err(issue) = self.trace.stop_thread(tid, Instant::now() + DEADLINE)
                    && self.identity(tid).ok() == Some(task.identity)
                {
                    return Err(issue);
                }
                if matches!(task.phase,StepPhase::Instruction(Instruction {disarmed:true,..}))
                    && self.identity(tid).ok() == Some(task.identity)
                {
                    self.program(tid)?;
                }
            }
            self.release_step_trap(task)
        })();
        result.and(self.release_until(task)).and(self.release_guard(task))
    }

    pub fn wait_for_step(&mut self, until: Instant) -> Result<()> {
        if self.steps.keys().all(|tid| self.trace.threads.get(tid).is_some_and(|t| t.stop.is_none()))
            && !self.has_runnable_stop()
        {
            self.trace.wait_for_change(until)?;
        }
        Ok(())
    }

    fn advance_step(&mut self, task: &mut StepTask, signals: &BTreeSet<i32>) -> Result<bool> {
        if self.fatal_pending() { return Err(error("step interrupted by pending fatal signal")); }
        if self.recovering_thread(task.tid) { return Err(error("Step interrupted by pending hardware breakpoint rollback")); }
        let tid = task.tid;
        if self.identity(tid).ok() != Some(task.identity) || self.trace.exec_observed() || self.trace.awaiting_fork() {
            return Err(error("step interrupted by target change or thread exit"));
        }
        if Instant::now() >= task.deadline { return Err(error("step deadline reached")); }
        let Some(stop) = self.trace.threads[&tid].stop else { return Ok(false) };
        if matches!(task.phase,StepPhase::SyscallExit) {
            task.phase = StepPhase::Ready;
            if !matches!(stop, Stop::Syscall) || super::super::syscalls::is_entry(tid)? {
                return Err(error("syscall step interrupted by another target event"));
            }
            // Leave a requested exit intact for dispatch after the entry
            // callback returns. Never deliver it recursively or step over it.
            if !self.filtered_syscall(tid)? {
                if task.remaining == 0 { return Ok(true); }
                return Err(error("step interrupted by a syscall catch"));
            }
            let thread=self.trace.threads.get_mut(&tid).unwrap();
            thread.control.handled = true;
            if !self.trace.syscall_all && !self.trace.syscall_threads.contains(&tid) {
                thread.stop = Some(Stop::Step);
            }
        }
        if let StepPhase::Instruction(instruction) = task.phase {
            if instruction.disarmed { self.program(tid)?; }
            task.phase = StepPhase::Ready;
            if self.trace.retry_exec_step(tid, instruction.exec_pc)?
                || (matches!(stop, Stop::Interrupt) && Some(self.step_position(tid)?.0) == instruction.pc)
            {
                return self.single_instruction(task);
            }
            if !matches!(self.trace.threads[&tid].stop, Some(Stop::Step | Stop::Interrupt)) {
                if self.suppressed(tid) && matches!(stop, Stop::Software {..} | Stop::Breakpoint {..}) {
                    return self.single_instruction(task);
                }
                return Err(error("step interrupted by a signal, breakpoint or target event"));
            }
        }
        if let Some(done)=self.transfer_stop(task,stop)? {return Ok(done)}
        if task.until.is_some(){
            self.guard_transfers(task)?;
            return self.advance_until(task,stop,signals)
        }
        if let StepPhase::Return(trap) = task.phase {
            if let Some(number) = delivery_number(stop)
                && self.delivery(tid, number, signals) == Delivery::Forward
            {
                self.trace.resume(tid)?;
                return Ok(false);
            }
            match stop {
                Stop::Interrupt | Stop::Event(libc::PTRACE_EVENT_CLONE) => {
                    self.trace.resume(tid)?;
                    return Ok(false);
                }
                Stop::Syscall if self.filtered_syscall(tid)? => {
                    self.trace.resume(tid)?;
                    return Ok(false);
                }
                Stop::Syscall => return Err(error("step interrupted by a syscall catch")),
                _ => {}
            }
            let dest = task.destination.unwrap();
            let ours = match (trap, stop) {
                (ReturnTrap::Hardware(slot), Stop::Breakpoint { slots, address }) =>
                    if cfg!(target_arch = "x86_64") { slots == 1 << slot } else { address == Some(dest.pc) },
                (ReturnTrap::Software, Stop::Software { address }) => address == dest.pc,
                (ReturnTrap::Scratch, Stop::Software { address }) =>
                    self.trace.redirected.is_some_and(|link| address == link.pad && link.tid == tid),
                _ => false,
            };
            if ours && !self.suppressed(tid) && task.line.is_some() && matches!(trap,ReturnTrap::Software) && self.new_step_event(tid)? {
                return Err(error("source step interrupted by user breakpoint"))
            }
            if !ours {
                if let Stop::Software {address} = stop
                    && (self.suppressed(tid) || (self.step_sites.contains_key(&address) && !self.new_step_event(tid)?))
                {
                    // Another task owns this site. Cross it without dropping our
                    // own return point or resuming unrelated debugger stops.
                    self.cross_step_site(tid, address, task.deadline)?;
                    self.trace.resume(tid)?;
                    return Ok(false);
                }
                return Err(error("step interrupted by a signal, breakpoint or target event"));
            }
            if matches!(trap, ReturnTrap::Software) {
                if let Some(sp) = dest.sp && regs::pc_sp(tid)?.1 != sp {
                    self.cross_step_site(tid, dest.pc, task.deadline)?;
                    self.trace.resume(tid)?;
                    return Ok(false);
                }
                crate::software_breakpoint::set_pc(tid, dest.pc)?;
            }
            self.release_step_trap(task)?;
            self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
        }

        loop {
            if let Some(dest) = task.destination {
                if dest.sp.is_some() { self.guard_transfers(task)?; }
                let (pc, sp) = self.step_position(tid)?;
                if pc == dest.pc && dest.sp.is_none_or(|expected| expected == sp) {
                    task.destination = None;
                    continue;
                }
                let can_resume = match self.trace.threads[&tid].stop {
                    Some(Stop::Step | Stop::Interrupt | Stop::ExecBoundary) => true,
                    Some(Stop::Syscall) => self.handled(tid),
                    _ => false,
                };
                if can_resume && pc != dest.pc && self.arm_step_trap(task, pc)? {
                    self.trace.resume(tid)?;
                    self.advanced(tid);
                    return Ok(false);
                }
                if pc != dest.pc && can_resume
                    && (self.trace.syscall_all || self.trace.syscall_threads.contains(&tid))
                {
                    return Err(error("cannot preserve syscall capture without a temporary breakpoint"));
                }
                return self.single_instruction(task);
            }
            if task.remaining == 0 { return Ok(true); }
            if task.args.mode=="finish" { self.guard_transfers(task)?; }
            if task.line.is_some() {
                if let Some(done)=self.advance_line(task)? {return Ok(done)}
                continue;
            }
            // At entry PC may already point past the syscall. Do not
            // decode that instruction as the one to execute for nexti.
            if matches!(task.args.mode.as_str(), "step" | "next")
                && matches!(self.trace.threads[&tid].stop, Some(Stop::Syscall))
                && super::super::syscalls::is_entry(tid)? {
                self.trace.step_syscall(tid)?;
                self.advanced(tid);
                task.remaining -= 1;
                task.phase = StepPhase::SyscallExit;
                return Ok(false);
            }
            if task.args.mode == "step" {
                task.remaining -= 1;
                return self.single_instruction(task);
            }
            let (pc, sp) = self.step_position(tid)?;
            let (decoder, width) = disassembly::decoder(regs::ARCH)?;
            let scan=matches!(task.args.mode.as_str(),"branch"|"call"|"finish");
            let mut bytes = [0; 4096];
            let size=if scan {bytes.len()} else {width as usize};
            let got = self.trace.read_code_prefix(pc, &mut bytes[..size])?;
            let decoded = decoder.disasm_count(&bytes[..got], pc, if scan {4096} else {1})?;
            let insn = decoded.iter().next().ok_or_else(|| error("could not decode instruction"))?;
            let flow = disassembly::instruction_flow(regs::ARCH, insn.id());
            if scan && flow==Flow::Other {
                // Only cross decoded fall-through instructions. Never guess
                // beyond a partial instruction, control transfer or syscall.
                let mut last=pc;
                for op in decoded.iter(){
                    last=op.address();
                    if disassembly::instruction_flow(regs::ARCH,op.id())!=Flow::Other {break}
                }
                if last>pc && !self.user_site(last) {
                    task.destination=Some(Destination{pc:last,sp:None,call:None});
                    continue
                }
            }
            match task.args.mode.as_str() {
                "branch" if flow.is_branch() => {
                    task.remaining -= 1;
                    if task.remaining == 0 { return Ok(true); }
                }
                "call" if flow == Flow::Call => {
                    task.remaining -= 1;
                    if task.remaining == 0 && !task.args.follow.unwrap_or(false) { return Ok(true); }
                }
                "next" | "finish" => {
                    if task.args.mode == "next" || flow == Flow::Return { task.remaining -= 1; }
                    if flow == Flow::Call {
                        task.destination = Some(Destination {
                            pc: pc + insn.bytes().len() as u64, sp: Some(sp),
                            call: (task.args.mode == "next" && task.args.scratchpad).then_some(pc),
                        });
                        continue;
                    }
                }
                _ => {}
            }
            return self.single_instruction(task);
        }
    }

    fn cross_step_site(&mut self, tid: i32, address: u64, deadline: Instant) -> Result<()> {
        let until = deadline.min(Instant::now() + DEADLINE);
        self.with_frozen_until(until, |live| {
            let result = live.trace.step_software(tid, address, until);
            if result.is_ok() || !matches!(live.trace.threads.get(&tid).and_then(|t| t.stop),
                Some(Stop::Software { address: old }) if old == address) {
                live.advanced(tid);
            }
            result?;
            Ok(())
        })?;
        if !matches!(self.trace.threads.get(&tid).and_then(|t| t.stop), Some(Stop::Step | Stop::Interrupt | Stop::Syscall)) {
            return Err(error("step interrupted while crossing software breakpoint"));
        }
        Ok(())
    }

    // A rejected resume leaves the same kernel stop in place. Do not let
    // dispatch see it as a new hit or invalidate an outstanding signal decision.
    pub(super) fn advanced(&mut self, tid: i32) {
        self.inline_stops.remove(&tid);
        if let Some(t) = self.trace.threads.get_mut(&tid) { t.control.advanced(); }
    }

    fn single_instruction(&mut self, task: &mut StepTask) -> Result<bool> {
        let tid = task.tid;
        let stop = self.trace.threads[&tid].stop;
        let disarmed = matches!(stop, Some(Stop::Breakpoint {..}));
        let pc = self.step_position(tid)?.0;
        let patched = matches!(stop,Some(Stop::Software {..}))
            || (!disarmed && self.step_sites.contains_key(&pc) && !self.user_site(pc));
        if patched {
            self.cross_step_site(tid, pc, task.deadline)?;
            if !matches!(self.trace.threads[&tid].stop, Some(Stop::Syscall)) { return Ok(false); }
        } else if self.trace.at_syscall(tid,pc) {
            if disarmed { breakpoint::disarm(tid)?; }
            let entry = self.trace.syscall_stop(tid, task.deadline.min(Instant::now()+DEADLINE));
            if disarmed { self.program(tid)?; }
            entry?;
            self.advanced(tid);
        } else {
            return self.step_native_instruction(task,pc,stop,disarmed);
        }
        if !matches!(self.trace.threads[&tid].stop, Some(Stop::Syscall))
            || !super::super::syscalls::is_entry(tid)? || !self.filtered_syscall(tid)? {
            return Err(error("step interrupted at syscall entry"));
        }
        self.trace.step_syscall(tid)?;
        task.phase = StepPhase::SyscallExit;
        Ok(false)
    }

    fn step_native_instruction(&mut self, task:&mut StepTask,pc:u64,stop:Option<Stop>,disarmed:bool)->Result<bool>{
        let tid=task.tid;
        if disarmed { breakpoint::disarm(tid)?; }
        task.phase = StepPhase::Instruction(Instruction {exec_pc: None, disarmed, pc:Some(pc)});
        let syscall_exit = matches!(stop,Some(Stop::Syscall)) && self.handled(tid)
            && !super::super::syscalls::is_entry(tid)?;
        let exec_pc = self.trace.start_single_step(tid, syscall_exit)?;
        self.advanced(tid);
        if let StepPhase::Instruction(i) = &mut task.phase { i.exec_pc = exec_pc; }
        Ok(false)
    }

    fn arm_step_trap(&mut self, task: &mut StepTask, pc: u64) -> Result<bool> {
        let tid = task.tid;
        let dest = task.destination.unwrap();
        let mut slots = self.slots(tid).into_iter()
            .map(|(_, point)| Some((point.address, point.kind))).collect::<Vec<_>>();
        if slots.contains(&Some((dest.pc, Kind::Hardware))) { return Ok(false); }
        let index = slots.len();
        slots.push(Some((dest.pc, Kind::Hardware)));
        self.programmed.remove(&tid);
        if self.program_guarded(tid, task.deadline, task.escape.as_mut(), &mut slots, true)? {
            task.phase = StepPhase::Return(ReturnTrap::Hardware(index));
            if task.escape.as_ref().is_some_and(|g|!g.hardware.is_empty()) {
                crate::audit::record(||crate::audit::Event::Step{tid,step:task.id,state:"guard_armed",mode:"hardware",address:None});
            }
            crate::audit::record(|| crate::audit::Event::Step{tid,step:task.id,state:"armed",mode:"hardware",address:Some(dest.pc)});
            return Ok(true);
        }
        self.program(tid)?;
        if let (Some(call), Some(sp)) = (dest.call, dest.sp)
            && self.trace.redirected.is_none()
            && !task.escape.as_ref().is_some_and(escape::Guard::may_unwind)
        {
            if pc == call { return Ok(false); }
            if let Some(guard)=&mut task.escape {self.install_guard(guard,task.deadline)?;}
            if self.arm_scratch_return(tid, dest.pc, sp)? {
                task.phase = StepPhase::Return(ReturnTrap::Scratch);
            crate::audit::record(|| crate::audit::Event::Step{tid,step:task.id,state:"armed",mode:"scratchpad",address:Some(dest.pc)});
                return Ok(true);
            }
        }
        let armed=self.with_frozen_until(task.deadline.min(Instant::now()+DEADLINE),|live|{
            live.install_frozen_guard(task.escape.as_mut())?;
            live.acquire_frozen_site(dest.pc)
        })?;
        if armed {
            task.phase = StepPhase::Return(ReturnTrap::Software);
            crate::audit::record(|| crate::audit::Event::Step{tid,step:task.id,state:"armed",mode:"software",address:Some(dest.pc)});
            return Ok(true);
        }
        Ok(false)
    }

    fn user_site(&self, address: u64) -> bool {
        self.loader_hook == Some(address) || self.points.values().any(|p|
            p.active && p.kind == Kind::Software && p.address == address)
    }

    fn acquire_step_site(&mut self, address: u64, deadline: Instant) -> Result<bool> {
        if let Some(count) = self.step_sites.get_mut(&address) {
            *count += 1;
            return Ok(true);
        }
        self.with_frozen_until(deadline.min(Instant::now()+DEADLINE),|live|live.acquire_frozen_site(address))
    }

    fn acquire_frozen_site(&mut self,address:u64)->Result<bool> {
        if let Some(count)=self.step_sites.get_mut(&address) {
            *count+=1;
            return Ok(true)
        }
        if !self.user_site(address) && !self.trace.patch_return(address)? {
            return Ok(false);
        }
        self.step_sites.insert(address, 1);
        Ok(true)
    }

    fn release_step_trap(&mut self, task: &mut StepTask) -> Result<()> {
        let StepPhase::Return(trap) = task.phase else { return Ok(()) };
        if let Some(guard)=&mut task.escape {guard.hardware.clear();}
        let same = self.identity(task.tid).ok() == Some(task.identity) && !self.trace.exec_observed();
        match trap {
            ReturnTrap::Hardware(_) if same => self.program(task.tid)?,
            ReturnTrap::Hardware(_) => {}
            ReturnTrap::Scratch => {
                if same { self.restore_scratch_return(task.tid)?; }
                self.trace.redirected = None;
            }
            ReturnTrap::Software => {
                // The cleanup queue takes ownership of the last reference.
                task.phase = StepPhase::Ready;
                let address = task.destination.unwrap().pc;
                if task.line.is_none() && task.remaining==0 && let Some(guard)=&mut task.escape {
                    self.release_sites(std::iter::once(address).chain(guard.drain_sites()))?;
                } else {
                    self.release_site(address)?;
                }
            }
        }
        task.phase = StepPhase::Ready;
        Ok(())
    }

    fn release_site(&mut self, address:u64)->Result<()> {
        self.release_sites([address])
    }

    fn release_sites(&mut self, sites:impl IntoIterator<Item=u64>)->Result<()> {
        for address in sites {
            let count=self.step_sites.get_mut(&address).unwrap();
            *count-=1;
            if *count==0 {
                self.step_sites.remove(&address);
                if !self.user_site(address) { self.cleanup.sites.insert(address); }
            }
        }
        self.retire_step_sites()
    }

    fn retire_step_sites(&mut self) -> Result<()> {
        if self.cleanup.sites.is_empty() { return Ok(()); }
        if self.trace.exec_observed() || self.trace.threads.is_empty() {
            self.cleanup.sites.clear();
            return Ok(());
        }
        self.with_frozen(|live| {
            live.trace.rewind_software_stops()?;
            let mut result=Ok(());
            let deadline=Instant::now()+DEADLINE;
            for address in live.cleanup.sites.iter().copied().collect::<Vec<_>>() {
                if live.user_site(address) || live.step_sites.contains_key(&address) {
                    live.cleanup.sites.remove(&address);
                    continue;
                }
                if let Err(e)=live.trace.remove_return_trap(address,deadline) {
                    result=result.and(Err(e));
                    continue;
                }
                live.cleanup.sites.remove(&address);
                for thread in live.trace.threads.values_mut() {
                    if matches!(thread.stop, Some(Stop::Software { address: at }) if at == address) {
                        thread.stop=Some(Stop::Interrupt);
                    }
                }
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_cleanup_retries_without_another_client_request() {
        let mut child = std::process::Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let tid = child.id() as i32;
        let mut live = Live::attach(tid).unwrap();
        live.unhold(tid);
        live.trace.threads.get_mut(&tid).unwrap().control.begin_callback();
        let args = serde_json::from_value(serde_json::json!({"tid":tid,"mode":"step"})).unwrap();
        live.start_step(1, args).unwrap();
        live.cleanup.fail_next = true;
        assert!(live.finish_callback(tid, None).is_err());
        assert!(!live.in_callback(tid) && live.recovering_thread(tid));
        assert!(!live.thread_running(tid) && live.cleanup_deadline().is_some());
        assert!(live.resume(tid).is_err());
        live.tick(&BTreeSet::new()).unwrap();
        assert!(live.thread_running(tid) && live.cleanup_deadline().is_none());

        let scope = live.pause_scope(2, Some(vec![tid]), Instant::now() + DEADLINE).unwrap();
        // Reuse the same numeric tid and scope with a different incarnation.
        let current = live.trace.threads.get_mut(&tid).unwrap();
        let original = current.identity;
        current.identity = original + 1;
        live.release_scope(scope).unwrap();
        assert!(live.paused(tid) && !live.thread_running(tid));
        live.close().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
