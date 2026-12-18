//! Mirrors GDB's longjmp/exception-resume protocol. The normal return trap
//! stays live while nested handlers and destructors run in deeper frames.
use super::*;
use super::probes::Probe;
use super::source_step::FrameId;

pub(super) struct Guard {
    reference: Option<FrameId>,
    hooks: BTreeMap<u64,Probe>,
    landing: Option<u64>,
    exiting: bool,
}

impl Guard {
    pub(super) fn may_unwind(&self)->bool {
        self.hooks.values().any(|p| matches!(p,Probe::Unwind(_)))
    }
}

impl Live {
    pub(super) fn guard_transfers(&mut self,task:&mut StepTask)->Result<()> {
        if task.escape.is_some() {return Ok(())}
        let deadline=task.deadline.min(Instant::now()+DEADLINE);
        let sites=self.runtime_probes.discover(&self.root,deadline)?;
        let reference=task.until.as_ref().map(|u|u.frame).or_else(|| {
            let frames=self.step_frames(task.tid,deadline).ok()?;
            // finish wants to reach the caller, even when the callee
            // catches and handles an exception itself.
            frames.get(usize::from(task.args.mode=="finish")).copied()
        });
        let guard=task.escape.insert(Guard {reference,hooks:BTreeMap::new(),landing:None,exiting:false});
        if !sites.is_empty() {
            self.with_frozen_until(deadline,|live|{
                for (at,probe) in sites {
                    if live.acquire_step_site(at,deadline)? {
                        guard.hooks.insert(at,probe);
                    }
                }
                Ok(())
            })?;
        }
        crate::audit::record(||crate::audit::Event::Step {
            tid:task.tid,step:task.id,state:"guard",address:None,
            mode:match (guard.may_unwind(),guard.hooks.values().any(|p| matches!(p,Probe::Longjmp(_)|Probe::JumpInstruction))) {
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
        let mut result=Ok(());
        for at in guard.landing.take().into_iter().chain(std::mem::take(&mut guard.hooks).into_keys()) {
            result=result.and(self.release_site(at));
        }
        result
    }

    // Called before classifying a trap as an ordinary destination or a
    // peer's step site. A matching user breakpoint always gets priority.
    pub(super) fn transfer_stop(&mut self,task:&mut StepTask,stop:Stop)->Result<Option<bool>> {
        let Some(guard)=&mut task.escape else {return Ok(None)};
        // pthread_exit uses forced unwinding and an internal libc longjmp.
        // Let the normal thread-exit event reject the step, never report
        // the start_thread cleanup stub as a successful return.
        if guard.exiting {return Ok(None)}
        let tid=task.tid;
        let at=match stop {
            Stop::Software{address} if !self.new_step_event(tid)? => address,
            Stop::Step if task.trap.is_none() && task.until.as_ref().is_none_or(|u|!u.armed()) =>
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
                Probe::JumpInstruction=>landed=true,
                Probe::ThreadExit=>guard.exiting=true,
            }
            self.cross_step_site(tid,at,task.deadline)?;
            if guard.exiting { self.drop_guard_sites(guard)?; }
        } else {return Ok(None)}

        if landed {
            let pc=self.step_position(tid)?.0;
            let deeper=if let Some(reference)=guard.reference {
                self.step_frames(tid,task.deadline)?.iter().skip(1).any(|f|*f==reference)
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
        if task.trap.is_some() || task.until.as_ref().is_some_and(UntilPlan::armed) {
            self.trace.resume(tid)?;
            self.advanced(tid);
        }
        Ok(Some(false))
    }
}
