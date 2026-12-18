// Source operations are continuations of the same per-thread task as si/ni.
// Never hold a process-wide freeze while waiting for a call or a source line.
use super::*;
use aidbg_model::{SourceLine,SourceRange,VAddr};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) struct FrameId { pub(super) caller:u64, pub(super) caller_sp:u64 }

impl Live {
    // The return PC plus the caller's SP identifies an invocation across
    // prologue, alloca and cleanup code. Don't evaluate locals during a step.
    pub(super) fn step_frames(&self, tid:i32, deadline:Instant, callers:usize) -> Result<(Vec<FrameId>,bool)> {
        let mut registers=regs::read(tid)?.stack;
        if let Some(Stop::Software{address})=self.trace.threads.get(&tid).and_then(|t|t.stop) {
            registers.set(regs::PC,Some(address));
        }
        let images=&mut *self.live_stack_images()?;
        let mut pointers=Vec::new();
        let stack=images.images.walk_prefix(&self.trace,registers,&images.modules,&self.root,
            images.executable.as_ref(),deadline,crate::unwind::WalkLimit::Registers(callers.saturating_add(1)),|_,r|pointers.push(r.get(regs::SP).ok()));
        let cfi=stack.frames.get(1).is_some_and(|f|f.method=="cfi");
        let frames=stack.frames.iter().zip(pointers).skip(1)
            .take_while(|(f,sp)|sp.is_some() && matches!(f.method,"cfi"|"frame_pointer"))
            .map(|(f,sp)|Ok(FrameId {caller:VAddr::parse_hex_or_dec(&f.pc)?.0,caller_sp:sp.unwrap()}))
            .collect::<Result<Vec<_>>>()?;
        Ok((frames,cfi))
    }

    fn frame_id(&self,tid:i32,deadline:Instant)->Result<FrameId>{
        self.step_frames(tid,deadline,1)?.0.first().copied()
            .ok_or_else(||error("Cannot identify caller for source stepping. Use stepi or nexti."))
    }
}

pub(super) struct UntilPlan {
    pub(super) frame: FrameId,
    pub(super) sites:Vec<u64>,
    pub(super) hardware:Option<usize>,
    software:Vec<u64>,
    started:bool,
}
impl UntilPlan {
    pub(super) fn armed(&self)->bool {self.hardware.is_some() || !self.software.is_empty()}
    pub(super) fn new(live:&Live,args:&api::StepArgs,deadline:Instant)->Result<Self>{
        if args.locations.len()>256 {return Err(error("Too many until locations. Specify a more precise source path."))}
        let frame=live.frame_id(args.tid,deadline)?;
        let mut sites:Vec<_>=args.locations.iter().map(|at|at.0).collect();
        sites.push(frame.caller);
        sites.sort_unstable();
        sites.dedup();
        Ok(Self {frame,sites,hardware:None,software:vec![],started:false})
    }
}

impl Live {
    fn disarm_until(&mut self,tid:i32,identity:u64,plan:&mut UntilPlan)->Result<()> {
        if plan.hardware.take().is_some() && !self.trace.exec_observed() && self.identity(tid).ok()==Some(identity) {
            self.program(tid)?;
        }
        self.release_sites(plan.software.drain(..))
    }
    pub(super) fn release_until(&mut self,task:&mut StepTask)->Result<()> {
        if let Some(plan)=&mut task.until {self.disarm_until(task.tid,task.identity,plan)?}
        Ok(())
    }

    pub(super) fn advance_until(&mut self,task:&mut StepTask,stop:Stop,signals:&BTreeSet<i32>)->Result<bool>{
        let tid=task.tid;
        let plan=task.until.as_mut().unwrap();
        if plan.armed() {
            if matches!(stop,Stop::Interrupt|Stop::Event(libc::PTRACE_EVENT_CLONE))
                || (matches!(stop,Stop::Syscall) && self.filtered_syscall(tid)?)
                || delivery_number(stop).is_some_and(|n|self.delivery(tid,n,signals)==Delivery::Forward) {
                self.trace.resume(tid)?;
                return Ok(false)
            }
            let (pc,_)=self.step_position(tid)?;
            let ours=match stop {
                Stop::Breakpoint {slots,address}=>plan.hardware.is_some_and(|base|{
                    plan.sites.iter().enumerate().any(|(i,&at)|pc==at &&
                        if cfg!(target_arch="x86_64"){slots==1<<(base+i)}else{address==Some(at)})
                }),
                Stop::Software{address} if !self.new_step_event(tid)?=>plan.software.contains(&address),
                _=>false,
            };
            if !ours {
                if let Stop::Software{address}=stop && self.step_sites.contains_key(&address) && !self.new_step_event(tid)? {
                    self.cross_step_site(tid,address,task.deadline)?;
                    self.trace.resume(tid)?;
                    return Ok(false)
                }
                return Err(error("until interrupted by a signal, breakpoint or target event"))
            }
            if matches!(stop,Stop::Software{..}) {crate::software_breakpoint::set_pc(tid,pc)?;}
            self.disarm_until(tid,task.identity,plan)?;
            if let Some(guard)=&mut task.escape {guard.hardware.clear();}
            self.trace.threads.get_mut(&tid).unwrap().stop=Some(Stop::Step);
        }
        let (pc,sp)=self.step_position(tid)?;
        if plan.started && ((pc==plan.frame.caller && sp==plan.frame.caller_sp)
            || (task.args.locations.contains(&VAddr(pc)) && self.frame_id(tid,task.deadline)?==plan.frame)) {
            return Ok(true)
        }
        plan.started=true;
        if plan.sites.contains(&pc) || matches!(stop,Stop::Breakpoint{..}|Stop::Software{..})
            || self.traced(tid) || self.suppress.contains(&tid) {
            return self.single_instruction(task)
        }
        let mut slots=self.slots(tid).into_iter().map(|(_,p)|Some((p.address,p.kind))).collect::<Vec<_>>();
        let base=slots.len();
        let overlap=plan.sites.iter().any(|&at|self.user_site(at) || slots.contains(&Some((at,Kind::Hardware))));
        slots.extend(plan.sites.iter().map(|&pc|Some((pc,Kind::Hardware))));
        self.programmed.remove(&tid);
        if self.program_guarded(tid,task.deadline,task.escape.as_mut(),&mut slots,!overlap)? {
            plan.hardware=Some(base);
        } else {
            self.program(tid)?;
            self.with_frozen_until(task.deadline.min(Instant::now()+DEADLINE),|live|{
                live.install_frozen_guard(task.escape.as_mut())?;
                for &address in &plan.sites {
                    if !live.acquire_frozen_site(address)? {return Err(error("Cannot install until breakpoint"))}
                    plan.software.push(address);
                }
                Ok(())
            })?;
        }
        self.trace.resume(tid)?;
        self.advanced(tid);
        Ok(false)
    }
}

pub(super) struct LinePlan {
    origin:SourceRange,
    current:SourceRange,
    visible:usize,
    line:SourceLine,
    fresh:bool,
    entered:Option<Destination>,
    returned:bool,
}

impl LinePlan {
    pub(super) fn new(live:&Live,tid:i32,deadline:Instant)->Result<Self>{
        let pc=live.step_position(tid)?.0;
        let origin=live.source_range(pc,deadline)?.ok_or_else(||error("No source at this PC. Use stepi or nexti."))?;
        let visible=live.inline_stops.get(&tid).filter(|(identity,at,_,_)|*at==pc && live.identity(tid).ok()==Some(*identity))
            .map_or(origin.inlines.len(),|(_,_,depth,_)|*depth);
        let line=visible_line(&origin,visible);
        Ok(Self {current:origin.clone(),origin,visible,line,fresh:true,entered:None,returned:false})
    }
}

fn visible_line(range:&SourceRange,depth:usize)->SourceLine {
    range.inlines.get(depth).map_or_else(||range.location.clone(),|(_,line)|line.clone())
}

impl Live {
    fn line_stop(&mut self,task:&mut StepTask,pc:u64,range:SourceRange,depth:usize)->Result<Option<bool>>{
        let line=visible_line(&range,depth);
        if !range.inlines.is_empty() {
            self.inline_stops.insert(task.tid,(task.identity,pc,depth,line.clone()));
        }
        task.remaining-=1;
        if task.remaining==0 {return Ok(Some(true))}
        task.line=Some(LinePlan {origin:range.clone(),current:range,visible:depth,line,fresh:true,entered:None,returned:false});
        Ok(None)
    }

    // None asks the parent loop to execute a new destination or counted step.
    pub(super) fn advance_line(&mut self,task:&mut StepTask)->Result<Option<bool>> {
        let tid=task.tid;
        let (pc,sp)=self.step_position(tid)?;
        let plan=task.line.as_mut().unwrap();
        let into=task.args.mode=="stepLine";
        let past=task.args.mode=="untilLine";
        if plan.fresh {
            plan.fresh=false;
            if into && plan.visible<plan.origin.inlines.len() {
                let range=plan.origin.clone();
                let depth=plan.visible+1;
                return self.line_stop(task,pc,range,depth)
            }
        } else if plan.entered.is_some() || plan.returned || !(plan.current.start..plan.current.end).contains(&pc) {
            let range=self.source_range(pc,task.deadline)?;
            if let Some(ret)=plan.entered.take() {
                let Some(r)=range else {
                    task.destination=Some(ret);
                    return Ok(None)
                };
                if let Some(body)=r.body && pc<body {
                    // Single-step the prologue to preserve branches, traps and
                    // hardware watchpoints before its first source statement.
                    plan.current=r;
                    plan.entered=Some(ret);
                } else {
                    let depth=r.inlines.len();
                    return self.line_stop(task,pc,r,depth)
                }
            } else if let Some(r)=range {
                let common=plan.origin.inlines.iter().take(plan.visible).zip(&r.inlines)
                    .take_while(|(a,b)|a.0==b.0).count();
                let depth=if into && common<r.inlines.len() && visible_line(&r,common)==plan.line {
                    common+1
                } else {common};
                let line=visible_line(&r,depth);
                let skipped=past && (plan.origin.function.unwrap_or(plan.origin.start)..plan.origin.end).contains(&pc);
                let change=r.function!=plan.origin.function || depth!=plan.visible || line!=plan.line;
                if plan.returned || (!skipped && change && ((r.statement && pc==r.start) || depth!=plan.visible || depth<r.inlines.len())) {
                    return self.line_stop(task,pc,r,depth)
                }
                plan.current=r;
            } else if plan.returned {
                task.remaining-=1;
                if task.remaining>0 {return Err(error("Returned to a frame without source information"))}
                return Ok(Some(true))
            } else {
                return Err(error("Left known source ranges. Inspect $pc or use stepi."))
            }
        }
        if matches!(self.trace.threads[&tid].stop,Some(Stop::Syscall)) && super::super::super::syscalls::is_entry(tid)? {
            self.trace.step_syscall(tid)?;
            self.advanced(tid);
            task.awaiting_exit=true;
            return Ok(Some(false))
        }
        let (decoder,width)=disassembly::decoder(regs::ARCH)?;
        let mut bytes=[0;128];
        let limit=(plan.current.end.saturating_sub(pc) as usize).clamp(width as usize,bytes.len());
        let got=self.trace.read_code_prefix(pc,&mut bytes[..limit])?;
        let decoded=decoder.disasm_count(&bytes[..got],pc,32)?;
        let first=decoded.iter().next().ok_or_else(||error("could not decode source instruction"))?;
        let flow=disassembly::instruction_flow(regs::ARCH,first.id());
        match flow {
            Flow::Call=>{
                self.guard_transfers(task)?;
                let plan=task.line.as_mut().unwrap();
                let ret=Destination{pc:pc+first.bytes().len() as u64,sp:Some(sp),call:None};
                if into {plan.entered=Some(ret)}
                else {task.destination=Some(ret);return Ok(None)}
            }
            Flow::Return=>plan.returned=true,
            Flow::Other if plan.entered.is_none() && !self.traced(tid) && !self.suppress.contains(&tid)=>{
                // Only skip a fully decoded straight-line prefix. Stop before
                // calls, branches, syscall barriers and the next line.
                let mut end=pc;
                let mut count=0;
                for insn in decoded.iter() {
                    if disassembly::instruction_flow(regs::ARCH,insn.id())!=Flow::Other
                        || insn.address()+insn.bytes().len() as u64>plan.current.end {break}
                    end=insn.address()+insn.bytes().len() as u64;
                    count+=1;
                }
                if count>=3 && !self.user_site(end) {
                    task.destination=Some(Destination{pc:end,sp:None,call:None});
                    return Ok(None)
                }
            }
            _=>{}
        }
        Ok(Some(self.single_instruction(task)?))
    }
}
