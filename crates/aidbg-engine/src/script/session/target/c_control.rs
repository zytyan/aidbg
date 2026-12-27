//! Temporary C stops share the trace owner with interactive commands. Only
//! the owner of the exact stopped incarnation may deliver or release a hit.
use super::*;

#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub struct CStop {
    pub tid:i32,
    pub identity:u64,
    pub sequence:u64,
    pub observed:Instant,
}

impl Live {
    pub fn c_stop(&self,tid:i32)->Option<CStop>{
        let t=self.trace.threads.get(&tid)?;
        t.stop?;
        Some(CStop{tid,identity:t.identity,sequence:t.observation.0,observed:t.observation.1})
    }

    pub fn c_initial(&self)->Option<CStop>{
        if !self.launched || self.trace.threads.len()!=1 || self.fatal_pending(){return None}
        let t=self.trace.threads.get(&self.pid)?;
        if t.control.hold!=Some(Hold::Debugger) || !matches!(t.stop,Some(Stop::ExecBoundary)) ||
            t.control.has_event() || t.control.scope.is_some(){return None}
        self.c_stop(self.pid)
    }
    pub fn continue_initial(&mut self,expected:CStop)->Result<()> {
        if self.c_initial()!=Some(expected){return Err(error("C_PROGRAM_STALE: startup stop changed"))}
        self.resume(expected.tid)?;
        self.unhold(expected.tid);
        Ok(())
    }

    pub fn check_c_control(&self,allow_startup:bool)->Result<()> {
        self.require_idle_call()?;
        self.verify()?;
        if self.cleanup_deadline().is_some() || !self.steps.is_empty() || self.fatal_pending() ||
            !self.pending_points.is_empty() || !self.points.is_empty() || !self.syscall_catches.is_empty(){
            return Err(error("C_CONTROL_BUSY: existing probe, fault, step or pending recovery. Inspect status first."))
        }
        if self.trace.threads.values().any(|t| t.control.held() ||
            t.stop.is_some_and(|s| !matches!(s,Stop::Interrupt))) &&
            !(allow_startup && self.c_initial().is_some()) {
            return Err(error("C_CONTROL_BUSY: an existing stop belongs to another operation. Inspect status first."))
        }
        Ok(())
    }

    /// Publish every point together. No thread is resumed between slot
    /// writes, and all affected banks are checked before the first mutation.
    pub fn arm_c_group(&mut self,owner:u32,sites:&[u64],selected:Option<i32>,deadline:Instant,
                       cancelled:&dyn Fn()->bool)->Result<()> {
        self.check_c_control(true)?;
        if sites.is_empty() || sites.len()>16 || sites.iter().collect::<BTreeSet<_>>().len()!=sites.len() {
            return Err(error("C_SLOTS: expected 1..16 distinct execution sites"))
        }
        let filter=selected.map(|tid|self.identity(tid).map(|identity|(tid,identity))).transpose()?;
        let stopped=self.stopped_before();
        let transaction=(|| {
            let check=|| {
                if cancelled(){return Err(error("C_CANCELLED: probe installation cancelled"))}
                if Instant::now()>=deadline{return Err(error("C_LIMIT: probe installation deadline expired"))}
                Ok(())
            };
            match selected {
                Some(tid)=>self.trace.stop_thread_checked(tid,deadline,&check)?,
                None=>self.trace.freeze_checked(deadline,&check)?,
            }
            let tids=self.original_tids(selected);
            if tids.is_empty() || filter.is_some_and(|(t,i)|self.identity(t).ok()!=Some(i)) {
                return Err(error("C_THREAD_STALE: selected thread exited while installing probes"))
            }
            for &tid in &tids {
                check()?;
                let stop=self.trace.threads.get(&tid).and_then(|t|t.stop);
                if !matches!(stop,Some(Stop::Interrupt|Stop::ExecBoundary)) {
                    return Err(error(format!("C_CONTROL_BUSY: thread {tid} has a pending event")))
                }
                let capacity=breakpoint::check_execution(tid,&[])?;
                if capacity<sites.len(){return Err(error(format!("C_SLOTS: thread {tid} has {capacity} execution slots for {} requested sites",sites.len())))}
            }
            check()?;
            for (i,&address) in sites.iter().enumerate() {
                let id=if i==0{owner}else{u32::MAX-sites.len() as u32+i as u32};
                self.points.insert(id,Point{owner,kind:Kind::Hardware,native_gdb:false,thread:filter,
                    temporary:false,active:true,address,hits:0});
            }
            for &tid in &tids {
                check()?;
                self.program(tid)?;
                breakpoint::check_execution(tid,sites)?;
            }
            check()
        })();
        let rollback=if transaction.is_err() && self.has_point(owner) {
            self.points.retain(|_,p|p.owner!=owner);
            self.queue_hardware_restore(filter);
            self.restore_hardware()
        }else{Ok(())};
        let release=self.restore_temporary_stops(&stopped);
        rollback.and(release).and(transaction)
    }

    /// A logical removal remains effective even when hardware reconciliation
    /// must continue in the cleanup queue. A dirty thread cannot be resumed.
    pub fn disarm_c_group(&mut self,owner:u32)->Result<()> {
        let Some(point)=self.points.get(&owner).copied() else{return Ok(())};
        if point.native_gdb || point.owner!=owner || point.kind!=Kind::Hardware {
            return Err(error("C_PROGRAM_STALE: wrong probe owner"))
        }
        let stopped=self.stopped_before();
        let deadline=Instant::now()+DEADLINE;
        let freeze=if self.trace.exec_observed() || self.trace.threads.is_empty(){Ok(())}
            else if let Some((tid,identity))=point.thread {
                if self.identity(tid).ok()==Some(identity) {self.trace.stop_thread(tid,deadline)}else{Ok(())}
            }else{self.trace.freeze(deadline)};
        self.points.retain(|_,p|p.owner!=owner);
        self.queue_hardware_restore(point.thread);
        let restore=self.restore_hardware();
        let release=self.restore_temporary_stops(&stopped);
        restore.and(release).and(freeze)
    }

    pub fn finish_c_hit(&mut self,stop:CStop)->Result<()> {
        if self.identity(stop.tid).ok()!=Some(stop.identity){return Ok(())}
        if !self.owns_event_stop(stop.tid){return Ok(())}
        if self.c_stop(stop.tid)!=Some(stop){return Err(error("C_STOP_STALE: observation changed"))}
        let result=self.finish_event(stop.tid);
        // finish_event consumes the event before calling ptrace. If that
        // resume failed, keep ownership of this exact observation for the
        // task's cleanup retry. A signal or a new hit gets its own dispatch.
        if result.is_err() && self.identity(stop.tid).ok()==Some(stop.identity)
            && !self.held(stop.tid) && !self.recovering_thread(stop.tid)
        {
            if self.c_stop(stop.tid)==Some(stop) {
                self.trace.threads.get_mut(&stop.tid).unwrap().control.begin_event();
            } else {
                // On ARM a single-step can finish before the resume fails.
                // Transfer only a synthetic step/interrupt to normal cleanup.
                self.release_interrupt(stop.tid,stop.identity,true)?;
            }
        }
        result
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_hit_resume_preserves_only_the_original_observation() {
        use std::io::{Read,Write};
        let mut child=ready_child();
        let tid=child.id() as i32;
        let mut live=Live::attach(tid).unwrap();
        live.resume_initial().unwrap();
        live.trace.stop_thread(tid,Instant::now()+DEADLINE).unwrap();
        live.trace.threads.get_mut(&tid).unwrap().control.begin_event();
        let hit=live.c_stop(tid).unwrap();
        live.cleanup.fail_release=true;
        assert!(live.finish_c_hit(hit).is_err());
        assert!(!live.thread_running(tid) && live.owns_event_stop(tid));
        assert!(live.tick().unwrap().is_empty());
        assert_eq!(live.c_stop(tid),Some(hit));
        live.finish_c_hit(hit).unwrap();
        assert!(live.thread_running(tid));
        live.trace.stop_thread(tid,Instant::now()+DEADLINE).unwrap();
        live.trace.threads.get_mut(&tid).unwrap().control.begin_event();
        let next=live.c_stop(tid).unwrap();
        assert_ne!(next.sequence,hit.sequence);
        assert!(live.finish_c_hit(hit).is_err());
        assert_eq!(live.c_stop(tid),Some(next));
        live.finish_c_hit(next).unwrap();
        live.close().unwrap();
        child.stdin.as_mut().unwrap().write_all(b"H").unwrap();
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let mut byte=[0];
        child.stdout.as_mut().unwrap().read_exact(&mut byte).unwrap();
        assert_eq!(byte,*b"H");
    }
}
