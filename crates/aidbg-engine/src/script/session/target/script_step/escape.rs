//! Mirrors GDB's longjmp/exception-resume protocol. The normal return trap
//! stays live while nested handlers and destructors run in deeper frames.
use super::*;
use super::probes::Probe;
use super::source_step::FrameId;

pub(super) struct Guard {
    reference: Option<FrameId>,
    hooks: BTreeMap<u64,Probe>,
    // Until a thread actually reaches a transfer, only that thread needs
    // to observe the runtime. Empty installed means no shared patches.
    installed: Vec<u64>,
    pub(super) hardware: Vec<u64>,
    landing: Option<u64>,
    exiting: bool,
}

impl Guard {
    pub(super) fn drain_sites(&mut self)->impl Iterator<Item=u64> {
        self.landing.take().into_iter().chain(self.installed.drain(..))
    }

    pub(super) fn may_unwind(&self)->bool {
        self.hooks.values().any(|p| matches!(p,Probe::Unwind(_)))
    }
}

impl Live {
    pub(super) fn guard_transfers(&mut self,task:&mut StepTask)->Result<()> {
        if task.escape.is_some() {return Ok(())}
        let deadline=task.deadline.min(Instant::now()+DEADLINE);
        let pc=self.step_position(task.tid)?.0;
        let hooks=self.runtime_probes.discover(&self.root,pc,deadline)?;
        let reference=if task.args.mode=="finish" {task.finish_frame}
            else if let Some(plan)=&task.until {Some(plan.frame)}
            else if hooks.is_empty() {None}
            else {self.step_frames(task.tid,deadline,1).ok().and_then(|(f,_)|f.first().copied())};
        let guard=task.escape.insert(Guard {reference,hooks,installed:vec![],hardware:vec![],landing:None,exiting:false});
        crate::audit::record(||crate::audit::Event::Step {
            tid:task.tid,step:task.id,state:"guard",address:None,
            mode:match (guard.may_unwind(),guard.hooks.values().any(|p| matches!(p,Probe::Longjmp(_)|Probe::JumpInstruction|Probe::JumpAfter(_)))) {
                (true,true)=>"unwind+longjmp",(true,false)=>"unwind",(false,true)=>"longjmp",_=>"unavailable"
            },
        });
        Ok(())
    }

    pub(super) fn release_guard(&mut self,task:&mut StepTask)->Result<()> {
        let Some(mut guard)=task.escape.take() else {return Ok(())};
        self.drop_guard_sites(&mut guard)
    }

    fn drop_guard_sites(&mut self,guard:&mut Guard)->Result<()> {
        self.release_sites(guard.drain_sites())
    }

    pub(super) fn install_guard(&mut self,guard:&mut Guard,deadline:Instant)->Result<()> {
        if !guard.installed.is_empty() || guard.hooks.is_empty() || guard.exiting {return Ok(())}
        self.with_frozen_until(deadline.min(Instant::now()+DEADLINE),|live|live.install_frozen_guard(Some(guard)))
    }

    pub(super) fn install_frozen_guard(&mut self,guard:Option<&mut Guard>)->Result<()> {
        let Some(guard)=guard else {return Ok(())};
        if guard.exiting || !guard.installed.is_empty() {return Ok(())}
        for &at in guard.hooks.keys() {
            if !self.acquire_frozen_site(at)? {
                return Err(error("Cannot install runtime transfer breakpoint"))
            }
            guard.installed.push(at);
        }
        Ok(())
    }

    pub(super) fn program_guarded(&mut self,tid:i32,deadline:Instant,escape:Option<&mut Guard>,
        slots:&mut Vec<Option<(u64,Kind)>>,allow_hardware:bool)->Result<bool> {
        if let Some(guard)=escape && !guard.exiting && guard.installed.is_empty() && !guard.hooks.is_empty() {
            if allow_hardware {
                let base=slots.len();
                let mut sites=Vec::new();
                for (&at,probe) in &guard.hooks {
                    let gate=match probe {Probe::JumpAfter(v)=>*v,_=>at};
                    if !sites.contains(&gate) {sites.push(gate)}
                }
                if !sites.iter().any(|&at|self.user_site(at) || slots.contains(&Some((at,Kind::Hardware)))) {
                    slots.extend(sites.iter().map(|&at|Some((at,Kind::Hardware))));
                    if breakpoint::session_program(tid,slots).is_ok() {
                        guard.hardware=sites;
                        return Ok(true)
                    }
                    slots.truncate(base);
                }
            }
            // If the destination also needs software, patch it and the
            // transfer sites together in the caller's single freeze.
            if !allow_hardware || breakpoint::session_program(tid,slots).is_err() {
                return Ok(false)
            }
            if let Err(e)=self.install_guard(guard,deadline) {
                self.program(tid)?;
                return Err(e)
            }
            return Ok(true)
        }
        Ok(allow_hardware && breakpoint::session_program(tid,slots).is_ok())
    }

    // Called before classifying a trap as an ordinary destination or a
    // peer's step site. A matching user breakpoint always gets priority.
    pub(super) fn transfer_stop(&mut self,task:&mut StepTask,stop:Stop)->Result<Option<bool>> {
        let tid=task.tid;
        let Some(guard)=&mut task.escape else {return Ok(None)};
        if !guard.hardware.is_empty() && let Stop::Breakpoint{slots,address}=stop {
            let pc=self.step_position(tid)?.0;
            let Some(i)=guard.hardware.iter().position(|&at|at==pc) else {return Ok(None)};
            let mut active=self.slots(tid).into_iter().map(|(_,p)|Some((p.address,p.kind))).collect::<Vec<_>>();
            if active.contains(&Some((pc,Kind::Hardware))) || self.user_site(pc) {return Ok(None)}
            if let Some(plan)=&task.until {
                active.extend(plan.sites.iter().map(|&at|Some((at,Kind::Hardware))));
            } else {
                active.push(Some((task.destination.unwrap().pc,Kind::Hardware)));
            }
            let ours=if cfg!(target_arch="x86_64"){slots==1<<(active.len()+i)}else{address==Some(pc)};
            if !ours {return Ok(None)}
            // The instruction has not run yet. Keep the return breakpoint,
            // switch to the precise software probes, then retry the same PC.
            breakpoint::session_program(tid,&active)?;
            guard.hardware.clear();
            self.trace.threads.get_mut(&tid).unwrap().stop=Some(Stop::Step);
            self.install_guard(guard,task.deadline)?;
            self.trace.resume(tid)?;
            self.advanced(tid);
            return Ok(Some(false))
        }
        // pthread_exit uses forced unwinding and an internal libc longjmp.
        // Let the normal thread-exit event reject the step, never report
        // the start_thread cleanup stub as a successful return.
        if guard.exiting {return Ok(None)}
        let at=match stop {
            Stop::Software{address} if !self.new_step_event(tid)? => address,
            Stop::Step if task.phase.trap().is_none() && task.until.as_ref().is_none_or(|u|!u.armed()) =>
                self.step_position(tid)?.0,
            _=>return Ok(None),
        };
        let mut landed=false;
        if guard.landing==Some(at) {
            if matches!(stop,Stop::Software{..}) {
                crate::software_breakpoint::set_pc(tid,at)?;
                self.trace.threads.get_mut(&tid).unwrap().stop=Some(Stop::Step);
            }
            guard.landing=None;
            self.release_site(at)?;
            landed=true;
        } else if let Some(&probe)=guard.hooks.get(&at) {
            // Preserve a restartable PC even if argument decoding or landing
            // installation fails while another thread still owns this site.
            if matches!(stop,Stop::Software{..}) {
                crate::software_breakpoint::set_pc(tid,at)?;
            }
            self.install_guard(guard,task.deadline)?;
            if let Some(old)=guard.landing.take() {self.release_site(old)?;}
            match probe {
                Probe::Unwind(register)|Probe::Longjmp(register)=>{
                    let registers=regs::read(tid)?.stack;
                    let pc=registers.get(register)? & !registers.instruction_pac_mask();
                    if !probes::aligned(pc) || guard.hooks.contains_key(&pc)
                        || !self.acquire_step_site(pc,task.deadline)? {
                        return Err(error("Unable to follow runtime transfer to a verified executable location"))
                    }
                    guard.landing=Some(pc);
                }
                Probe::JumpInstruction|Probe::JumpAfter(_)=>landed=true,
                Probe::ThreadExit=>guard.exiting=true,
            }
            self.cross_step_site(tid,at,task.deadline)?;
            if guard.exiting { self.drop_guard_sites(guard)?; }
        } else {return Ok(None)}

        if landed {
            let pc=self.step_position(tid)?.0;
            let deeper=if let Some(reference)=guard.reference {
                self.step_frames(tid,task.deadline,usize::MAX)?.0.iter().skip(1).any(|f|*f==reference)
            } else {false};
            crate::audit::record(||crate::audit::Event::Step {
                tid,step:task.id,state:"landed",mode:if deeper {"nested"} else {"escape"},address:Some(pc)
            });
            if !deeper {return Ok(Some(true))}
            // A peer can still own this landing pad. Cross its original
            // instruction once, without swallowing a user event at a jump target.
            if pc==at && (self.step_sites.contains_key(&at) || self.user_site(at)) {
                self.cross_step_site(tid,at,task.deadline)?;
            }
        }
        if task.phase.trap().is_some() || task.until.as_ref().is_some_and(UntilPlan::armed) {
            self.trace.resume(tid)?;
            self.advanced(tid);
        }
        Ok(Some(false))
    }
}
