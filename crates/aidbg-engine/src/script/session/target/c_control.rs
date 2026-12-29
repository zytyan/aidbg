//! Temporary C stops share the trace owner with interactive commands. Only
//! the owner of the exact stopped incarnation may deliver or release a hit.
use super::*;
mod returns;
pub use returns::ReturnCounts;

#[derive(Clone,Copy,PartialEq,Eq,Debug)]
pub struct CStop {
    pub tid:i32,
    pub identity:u64,
    pub sequence:u64,
    pub observed:Instant,
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum CProbe{
    Return{entry:u64},
    Point{address:u64,kind:Kind,tids:Vec<i32>},
    Signal(i32),
    Syscall{number:u64,phase:u8},
}
pub struct CSignal {
    pub number:i32,
    pub code:i32,
    pub errno:i32,
    pub sender:Option<(i32,u32)>,
    pub fault:Option<u64>,
    pub retained:bool,
}
#[derive(Clone,Copy,Default)]
pub struct SyscallCounts {
    pub stops:u64,
    pub unpaired:u64,
    pub filtered_us:u64,
}

// A numeric TID is bound to its current incarnation at installation.
type PointThreads=BTreeMap<u64,(Kind,BTreeSet<(i32,u64)>)>;

pub(super) struct Group{
    point_threads:PointThreads,
    // None includes future threads. A finite set lets us leave unrelated
    // threads and their debug registers alone during install and rollback.
    hardware_threads:Option<BTreeSet<(i32,u64)>>,
    owner:u32,
    filter:Option<(i32,u64)>,
    signals:BTreeSet<i32>,
    filters:BTreeMap<u64,u8>,
    software:bool,
    hardware:bool,
    failure:Option<&'static str>,
    internal:Duration,
    pairs:super::super::syscalls::Selected,
    counts:SyscallCounts,
    returns:returns::State,
}
impl Group {
    pub(super) fn visible(&self,address:u64,key:(i32,u64))->bool {
        self.point_threads.get(&address).is_none_or(|(_,threads)|threads.contains(&key))
    }
    // An unfiltered return observer can share a filtered entry trap.
    pub(super) fn programs(&self,address:u64,key:(i32,u64))->bool {
        self.visible(address,key) || self.returns.requested.contains(&address)
    }
    fn stop_members(&self)->Option<&BTreeSet<(i32,u64)>> {
        if self.software || (!self.filters.is_empty() && self.filter.is_none()){return None}
        self.hardware_threads.as_ref()
    }
    fn accepts(&self,tid:i32,identity:u64)->bool{self.filter.is_none_or(|scope|scope==(tid,identity))}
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
        if self.c_group.is_some() || self.cleanup_deadline().is_some() || !self.steps.is_empty() || self.fatal_pending() ||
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

    pub fn has_c_group(&self,owner:u32)->bool{self.c_group.as_ref().is_some_and(|g|g.owner==owner)}

    pub fn check_c_group(&self,owner:u32)->Result<()>{
        let g=self.c_group.as_ref().filter(|g|g.owner==owner).ok_or("C_PROBE_STALE: observation ended")?;
        if let Some(reason)=g.failure{return Err(error(reason))}
        Ok(())
    }

    /// Publish a fixed set while all affected threads are stopped. The
    /// logical owner also exists for signal-only and syscall-only groups.
    pub fn arm_c_group(&mut self,owner:u32,sites:&[CProbe],selected:Option<i32>,bindings:&CDependencies,
                       deadline:Instant,cancelled:&dyn Fn()->bool)->Result<()> {
        self.check_c_control(true)?;
        if sites.is_empty() || sites.len()>16 || owner>u32::MAX-16 {
            return Err(error("C_SLOTS: expected 1..16 event entries"))
        }
        let filter=selected.map(|tid|self.identity(tid).map(|identity|(tid,identity))).transpose()?;
        let mut hardware=vec![];
        let mut physical=vec![];
        let mut returns=returns::State::default();
        let mut software=false;
        let mut syscalls=false;
        let mut signals=BTreeSet::new();
        let mut addresses=BTreeSet::new();
        let mut filters=BTreeMap::new();
        let mut point_threads=PointThreads::new();
        for site in sites {
            match *site {
                CProbe::Return{entry}=>returns.request(entry)?,
                CProbe::Point{address,kind,ref tids}=>{
                    if !tids.is_empty(){
                        let threads=tids.iter().map(|&tid|self.identity(tid).map(|id|(tid,id))).collect::<Result<_>>()?;
                        point_threads.insert(address,(kind,threads));
                    }
                    if !addresses.insert(address){return Err(error("C_SITE_ALIAS: use one block per distinct address"))}
                    physical.push((address,kind));
                    if kind==Kind::Software {
                        if self.trace.has_patch(address){return Err(error("C_CONTROL_BUSY: software site already owned"))}
                        software=true;
                    }else{hardware.push((address,kind));}
                }
                CProbe::Signal(n)=>{
                    if !(1..=64).contains(&n) || n==libc::SIGKILL || !signals.insert(n){
                        return Err(error("C_SIGNAL: use one block per interceptable Linux signal"))
                    }
                }
                CProbe::Syscall{number,phase}=>{
                    let mask=filters.entry(number).or_insert(0);
                    if !(1..=3).contains(&phase) || *mask&phase!=0{return Err(error("C_SYSCALL: overlapping or invalid syscall phases"))}
                    *mask|=phase;
                    syscalls=true;
                }
            }
        }
        returns.add_entries(&mut physical,&mut hardware)?;
        let hardware_threads=if let Some(key)=filter {
            Some(BTreeSet::from([key]))
        }else if !hardware.is_empty() && returns.first().is_none() && hardware.iter().all(|(pc,_)|point_threads.contains_key(pc)){
            Some(hardware.iter().flat_map(|(pc,_)|point_threads[pc].1.iter().copied()).collect())
        }else{None};
        let group=Group{owner,filter,signals,filters,point_threads,hardware_threads,software,hardware:!hardware.is_empty(),failure:None,returns,
            internal:Duration::ZERO,pairs:Default::default(),counts:Default::default()};
        let stopped=self.stopped_before();
        let transaction=(|| {
            let check=|| {
                if cancelled(){return Err(error("C_CANCELLED: probe installation cancelled"))}
                if Instant::now()>=deadline{return Err(error("C_LIMIT: probe installation deadline expired"))}
                Ok(())
            };
            let interrupts=software || !hardware.is_empty() || syscalls;
            if interrupts {
                if let Some(members)=group.stop_members(){
                    for &(tid,_) in members {self.trace.stop_thread_checked(tid,deadline,&check)?;}
                }else{
                    self.trace.freeze_checked(deadline,&check)?;
                }
            }
            let tids=match group.stop_members(){
                Some(members)=>members.iter().map(|&(tid,_)|tid).collect(),
                None=>self.original_tids(selected),
            };
            if tids.is_empty() || filter.is_some_and(|(t,i)|self.identity(t).ok()!=Some(i)) {
                return Err(error("C_THREAD_STALE: selected thread exited while installing probes"))
            }
            if group.point_threads.values().any(|(_,threads)|threads.iter().any(|&(t,i)|self.identity(t).ok()!=Some(i))) {
                return Err(error("C_THREAD_STALE: a tid(...) member changed while installing probes"))
            }
            if interrupts{
                for tid in if software{self.original_tids(None)}else{tids.clone()} {
                    check()?;
                    let stop=self.trace.threads.get(&tid).and_then(|t|t.stop);
                    if !matches!(stop,Some(Stop::Interrupt|Stop::ExecBoundary)) {
                        return Err(error(format!("C_CONTROL_BUSY: thread {tid} has a pending event")))
                    }
                    if !hardware.is_empty() && selected.is_none_or(|t|t==tid) {
                        let key=(tid,self.identity(tid)?);
                        let mut capacity:Vec<_>=hardware.iter().copied().filter(|&(pc,_)|group.programs(pc,key)).collect();
                        // Require headroom for at least one live caller per thread.
                        if let Some(pc)=group.returns.first(){capacity.push((pc,Kind::Hardware));}
                        if !capacity.is_empty(){breakpoint::check_bank(tid,&capacity,false)?;}
                    }
                }
                bindings.validate_maps(&modules::map_entries(&self.root)?)?;
            }
            if syscalls{super::super::syscalls::verify_supported(tids[0])?;}
            check()?;
            self.c_group=Some(group);
            for (i,&(address,kind)) in physical.iter().enumerate() {
                let id=if i==0{owner}else{u32::MAX-physical.len() as u32+i as u32};
                check()?;
                if let Kind::Watch{length,..}=kind {
                    let value=self.trace.read_word(address,length)?;
                    self.watch_values.insert(id,value);
                }
                if kind==Kind::Software{self.trace.patch(address)?;}
                self.points.insert(id,Point{owner,kind,native_gdb:false,thread:filter,
                    temporary:false,active:true,address,hits:0});
            }
            if !hardware.is_empty(){
                for &tid in &tids {
                    check()?;
                    let slots:Vec<_>=self.slots(tid).into_iter().map(|(_,p)|(p.address,p.kind)).collect();
                    if slots.is_empty(){continue}
                    self.program(tid)?;
                    breakpoint::check_bank(tid,&slots,true)?;
                }
            }
            if syscalls {
                if let Some(tid)=selected {self.trace.syscall_threads.insert(tid);}else{self.trace.syscall_all=true;}
            }
            check()
        })();
        let rollback=if transaction.is_err() && self.has_c_group(owner) {self.remove_c_sites(owner)}else{Ok(())};
        let release=self.restore_temporary_stops(&stopped);
        rollback.and(release).and(transaction)
    }

    pub(super) fn clear_c_syscalls(&mut self){
        if let Some(group)=&self.c_group && !group.filters.is_empty(){
            if let Some((tid,_))=group.filter{self.trace.syscall_threads.remove(&tid);}else{self.trace.syscall_all=false;}
        }
    }

    pub fn c_syscall_counts(&self,owner:u32)->SyscallCounts{
        let Some(g)=self.c_group.as_ref().filter(|g|g.owner==owner) else{return SyscallCounts::default()};
        SyscallCounts{unpaired:g.pairs.unpaired+g.pairs.pending(&g.filters),..g.counts}
    }

    pub(super) fn c_syscall_stop(&mut self,tid:i32,identity:u64)->Result<Vec<Event>>{
        let Some(g)=self.c_group.as_mut().filter(|g|g.accepts(tid,identity) && !g.filters.is_empty() && g.failure.is_none())
            else{return Ok(vec![])};
        g.counts.stops+=1;
        let Ok(matched)=g.pairs.observe(tid,identity,g.owner,&g.filters) else{
            // Keep other observations from this tick dispatchable. The
            // owning task will see the failure and retire the entire group.
            g.failure=Some("C_SYSCALL: kernel did not supply an identifiable syscall stop");
            self.clear_c_syscalls();
            return Ok(vec![])
        };
        if g.counts.stops>=4096 {
            g.failure=Some("C_LIMIT: syscall trace reached 4096 kernel stops. Use a shorter window or a specific tid.");
            self.clear_c_syscalls();
            return Ok(vec![])
        }
        Ok(matched.into_iter().map(|row|Event::Syscall{tid,row:Box::new(row)}).collect())
    }

    pub(super) fn c_watch_interrupted(&mut self){
        if let Some(g)=&mut self.c_group {
            g.failure.get_or_insert("C_CAPTURE: another stop interrupted the watchpoint step. Inspect status.");
        }
    }

    // Called after resume, only for observations that never reached the VM.
    // The regular hit path accounts for delivered and queued stops separately.
    pub(super) fn c_internal_stop(&mut self,stop:Stop,observed:Instant){
        let Some(g)=&mut self.c_group else{return};
        let elapsed=observed.elapsed();
        let us=elapsed.as_micros() as u64;
        match stop{
            Stop::Syscall=>g.counts.filtered_us+=us,
            Stop::Breakpoint{..}=>g.returns.internal_time(us),
            Stop::Software{..}=>{}, // replay on a non-selected thread
            _=>return,
        }
        g.internal+=elapsed;
    }

    pub fn charge_c_stops(&mut self,charge:impl FnOnce(Duration)->bool){
        let Some(g)=&mut self.c_group else{return};
        let elapsed=std::mem::take(&mut g.internal);
        if !elapsed.is_zero() && !charge(elapsed){
            g.failure.get_or_insert("C_LIMIT: internal stops exhausted the rolling 100 ms stop budget. Use a shorter window or a specific tid.");
            self.clear_c_syscalls();
        }
    }

    pub fn c_signal_owner(&self,tid:i32,number:i32)->Option<u32>{
        let group=self.c_group.as_ref()?;
        (group.signals.contains(&number) && group.accepts(tid,self.identity(tid).ok()?)).then_some(group.owner)
    }
    pub fn c_signal(&self,tid:i32,number:i32,fault:Option<u64>)->Result<CSignal>{
        if !self.owns_event_stop(tid) || self.trace.threads.get(&tid).and_then(|t|t.stop).and_then(delivery_number)!=Some(number) {
            return Err(error("C_STOP_STALE: not the observed signal-delivery stop"))
        }
        let info=ptrace::getsiginfo(Pid::from_raw(tid))?;
        if info.si_signo!=number{return Err(error("C_STOP_STALE: signal number changed"))}
        let code=info.si_code;
        let sender=(matches!(code,libc::SI_USER|libc::SI_TKILL|libc::SI_QUEUE)
            || number==libc::SIGCHLD && (libc::CLD_EXITED..=libc::CLD_CONTINUED).contains(&code))
            // These siginfo variants carry both the sender pid and uid.
            .then(||unsafe{(info.si_pid(),info.si_uid())});
        Ok(CSignal{number,code,errno:info.si_errno,sender,fault,retained:self.paused(tid)})
    }

    // Called under the same freeze for failed installation and normal
    // release. Keep a failed patch registered for the next cleanup attempt.
    fn remove_c_sites(&mut self,owner:u32)->Result<()>{
        self.clear_c_syscalls();
        let group=self.c_group.as_ref().filter(|g|g.owner==owner).ok_or("C_PROGRAM_STALE: wrong probe owner")?;
        let replace=self.trace.exec_observed() || self.trace.threads.is_empty();
        if group.software && !replace{
            self.trace.rewind_software_stops()?;
            for point in self.points.values().filter(|p|p.owner==owner && p.kind==Kind::Software){
                if self.trace.has_patch(point.address){self.trace.unpatch(point.address)?;}
            }
        }
        let group=self.c_group.take().unwrap();
        self.points.retain(|id,p|{
            if p.owner!=owner{return true}
            self.watch_values.remove(id);
            false
        });
        if group.hardware && !replace {
            if let Some(members)=group.hardware_threads {
                self.cleanup.hardware.extend(members);
            }else{
                self.queue_hardware_restore(None);
            }
            self.restore_hardware()?;
        }
        Ok(())
    }

    pub fn disarm_c_group(&mut self,owner:u32)->Result<()> {
        let Some(group)=self.c_group.as_ref() else{return Ok(())};
        if group.owner!=owner{return Err(error("C_PROGRAM_STALE: wrong probe owner"))}
        let stopped=self.stopped_before();
        let deadline=Instant::now()+DEADLINE;
        let interrupt=group.hardware || group.software || !group.filters.is_empty();
        let freeze=if !interrupt || self.trace.exec_observed() || self.trace.threads.is_empty(){Ok(())}
            else if let Some(members)=group.stop_members(){
                members.iter().try_for_each(|&(tid,identity)|{
                    if self.trace.threads.get(&tid).is_some_and(|t|t.identity==identity){
                        self.trace.stop_thread(tid,deadline)
                    }else{Ok(())}
                })
            }else{self.trace.freeze(deadline)};
        let restore=if freeze.is_ok(){self.remove_c_sites(owner)}else{Ok(())};
        let release=self.restore_temporary_stops(&stopped);
        restore.and(release).and(freeze)
    }

    pub fn finish_c_hit(&mut self,stop:CStop)->Result<()> {
        if self.identity(stop.tid).ok()!=Some(stop.identity){return Ok(())}
        if !self.owns_event_stop(stop.tid){return Ok(())}
        if self.c_stop(stop.tid)!=Some(stop){return Err(error("C_STOP_STALE: observation changed"))}
        let result=if self.pending_signal(stop.tid) {
            // A subscription never changes signal disposition. Retained
            // faults keep their Hold. Normal deliveries resume with the
            // original signal, also on cancellation, errors and timeouts.
            self.trace.threads.get_mut(&stop.tid).unwrap().control.end_event();
            if self.paused(stop.tid){Ok(())}else{self.resume(stop.tid)}
        }else{self.finish_event(stop.tid)};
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
    fn failed_mixed_install_restores_the_original_bytes_and_releases_the_child() {
        use std::io::{Read,Write};
        let mut child=ready_child();
        let tid=child.id() as i32;
        let mut live=Live::attach(tid).unwrap();
        live.resume_initial().unwrap();
        let address=modules::map_entries(&live.root).unwrap().into_iter()
            .find(|(b,m)|b.inode!=0 && m.perms=="r-xp").unwrap().1.start;
        let original=live.trace.read_word(address,8).unwrap();
        let points=[CProbe::Point{address,kind:Kind::Software,tids:vec![]},
                    CProbe::Point{address:address+8,kind:Kind::Hardware,tids:vec![]}];
        live.cleanup.fail_program=1;
        let issue=live.arm_c_group(11,&points,None,&CDependencies::default(),
            Instant::now()+DEADLINE,&||false).unwrap_err();
        assert!(issue.to_string().contains("injected hardware programming failure"),"{issue}");
        assert!(live.c_group.is_none() && live.points.is_empty() && !live.trace.has_patch(address));
        assert_eq!(live.trace.read_word(address,8).unwrap(),original);
        assert!(live.thread_running(tid));
        live.arm_c_group(12,&points,None,&CDependencies::default(),Instant::now()+DEADLINE,&||false).unwrap();
        assert_ne!(live.trace.read_word(address,8).unwrap(),original);
        assert!(live.disarm_c_group(11).is_err());
        assert!(live.has_c_group(12));
        live.disarm_c_group(12).unwrap();
        assert_eq!(live.trace.read_word(address,8).unwrap(),original);
        live.close().unwrap();
        child.stdin.as_mut().unwrap().write_all(b"K").unwrap();
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let mut byte=[0];
        child.stdout.as_mut().unwrap().read_exact(&mut byte).unwrap();
        assert_eq!(byte,*b"K");
    }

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
