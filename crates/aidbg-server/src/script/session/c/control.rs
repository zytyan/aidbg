//! One task owns a group or an explicit pause. All VM exits, cancellation
//! and deadlines use the same ownership-checked release path.
use super::*;
use target::{CStop,ScopedPause,api::{Register,Registers}};
mod inspect;
mod events;
pub(in crate::script::session) use events::Cause;
pub(super) use inspect::Walk;

const HIT_LIMIT:Duration=Duration::from_millis(50);
const DUTY_LIMIT:Duration=Duration::from_millis(100);
const RESERVE:Duration=Duration::from_micros(250);

#[derive(Default)]
pub(super) struct Budget{
    recent:VecDeque<(Instant,Duration)>,
    used:Duration,
}
impl Budget {
    fn remaining(&mut self)->Duration{
        let now=Instant::now();
        while self.recent.front().is_some_and(|(t,_)|now.duration_since(*t)>=Duration::from_secs(1)) {
            self.used-=self.recent.pop_front().unwrap().1;
        }
        DUTY_LIMIT.saturating_sub(self.used)
    }
    fn charge(&mut self,elapsed:Duration){
        self.used+=elapsed;
        self.recent.push_back((Instant::now(),elapsed));
    }
    fn finish(&mut self,at:Instant)->u64{
        let elapsed=at.elapsed();
        self.charge(elapsed);
        elapsed.as_micros() as u64
    }
    fn deadline(&mut self,start:Instant,limit:Duration)->Result<Deadline>{
        let allowance=self.remaining();
        if allowance<=RESERVE{return Err(error("C_LIMIT: target has spent 100 ms stopped in the last second"))}
        Ok(Deadline{at:start+allowance.min(limit),duty:allowance<limit})
    }
}

impl Session {
    pub(in crate::script::session) fn charge_internal(&mut self,elapsed:Duration)->bool{
        self.pauses.charge(elapsed);
        self.pauses.remaining()>RESERVE
    }
}

#[derive(Clone,Copy)]
struct Deadline{at:Instant,duty:bool}
impl Deadline {
    fn work(self)->Instant{self.at-RESERVE}
    fn expired(self,at:&str)->Result<()>{
        if Instant::now()<self.work(){return Ok(())}
        let code=if self.duty{"C_LIMIT"}else{"C_PAUSE_TIMEOUT"};
        Err(error(format!("{code}: stop budget expired during {at}")))
    }
}

#[derive(Default,serde::Serialize)]
pub(super) struct Pauses {
    scope:Option<&'static str>,
    timeout_ms:u64,
    members:Vec<i32>,
    requests:u64,
    entered:u64,
    new_stops:u64,
    total_us:u64,
    longest_us:u64,
    outstanding:usize,
    install_us:u64,
    remove_us:u64,
}
#[derive(Clone,Default,serde::Serialize)]
pub(super) struct Hits{
    observed:u64,delivered:u64,discarded:u64,overruns:u64,
    listen_us:u64,
    #[serde(skip)]
    armed_at:Option<Instant>,
    #[serde(skip_serializing_if="Option::is_none")]
    watch_pc:Option<&'static str>,
    register_values:u64,frame_values:u64,
    total_us:u64,longest_us:u64,
    syscall_stops:u64,unpaired_syscalls:u64,filtered_us:u64,retained_signals:u64,
    return_entries:u64,returns:u64,unreturned:u64,return_internal_us:u64,
}
impl Hits {
    // An installed group spans many hits and can survive timeout branches.
    // Account for it once, including a quiet window with no thread stops.
    fn finish_window(&mut self) {
        if let Some(start)=self.armed_at.take() {
            self.listen_us+=start.elapsed().as_micros() as u64;
        }
    }
}
struct Probe {
    id:u32,
    symbols:Vec<String>,
    entries:Vec<target::CProbe>,
    bindings:target::CDependencies,
    until:Instant,
    timeout:Duration,
    window:Window,
    timed_out:bool,
    initial:Option<CStop>,
    line:u64,
}
struct Pause {
    token:ScopedPause,
    mode:PauseScope,
    since:Instant,
    deadline:Deadline,
}
struct Hit {
    probe:u32,
    token:CStop,
    event:events::Observation,
    concurrent:VecDeque<events::Observation>,
    delivered:bool,
    deadline:Deadline,
}
impl Hit {
    fn record(&self,script:u64,state:&'static str){
        audit::record(||Event::CHit{script,probe:self.probe.into(),tid:self.token.tid,identity:self.token.identity,
            sequence:self.token.sequence,address:self.event.address,state,elapsed_us:self.token.observed.elapsed().as_micros() as u64});
    }
}
#[derive(Default)]
pub(super) struct Scope {
    pub sleeping:Option<Instant>,
    probe:Option<Probe>,
    current:Option<Hit>,
    queue:VecDeque<Hit>,
    pause:Option<Pause>,
    releasing:Option<(u64,Instant)>,
    selected:Option<i32>,
    // Keep identities across blocks. A TID copied into an ordinary C
    // integer cannot silently become a reference to a different thread.
    identities:BTreeMap<i32,u64>,
    frames:BTreeMap<i32,Arc<target::CFrame>>,
    cursors:Vec<inspect::Cursor>,
    stack:Vec<target::CStackFrame>,
    detail:target::StackDetail,
    frame_index:Option<usize>,
    registers:Option<Registers>,
    entry_regs:Option<crate::regs::Registers>,
    pub pauses:Pauses,
    hits:Hits,
}
impl Scope {
    pub fn hit_summary(&self)->Hits {
        let mut snapshot=self.hits.clone();
        snapshot.finish_window();
        snapshot
    }
    pub fn held(&self)->bool{self.current.is_some() || self.pause.is_some() || !self.queue.is_empty()}
    pub fn owns(&self,tid:i32)->bool {
        self.current.iter().chain(self.queue.iter()).any(|hit|hit.token.tid==tid)
            || self.pause.as_ref().is_some_and(|p|p.token.tids.contains(&tid))
    }
    pub fn waiting(&self)->bool{self.probe.as_ref().is_some_and(|p|!p.timed_out) && self.current.is_none()}
    pub fn startup(&self)->Option<CStop>{
        let p=self.probe.as_ref()?;
        if !self.held() && Instant::now()<p.until {p.initial}else{None}
    }
    pub fn active(&self,round:u64,tid:Option<i32>)->Value{
        let Some(p)=&self.probe else{return Value::Null};
        json!({"round":round,"sites":p.symbols,"tid":tid,"remaining_ms":p.until.saturating_duration_since(Instant::now()).as_millis() as u64,
            "current_tid":self.current.as_ref().map(|h|h.token.tid),"queued":self.queue.len()})
    }
    pub fn deadline(&self)->Option<Instant>{
        self.work_deadline().into_iter().chain(self.probe.as_ref().filter(|_|self.waiting()).map(|p|p.until)).chain(self.sleeping).min()
    }
    pub fn work_deadline(&self)->Option<Instant>{
        self.pause.iter().map(|p|p.deadline.work())
            .chain(self.current.iter().chain(self.queue.iter()).map(|h|h.deadline.work())).min()
    }
    pub fn check(&self)->Result<()>{
        if let Some(p)=&self.pause {p.deadline.expired("aidbg_pause block")?}
        if let Some(hit)=&self.current {hit.deadline.expired("hit handling")?}
        if self.queue.iter().any(|h|Instant::now()>=h.deadline.work()){
            return Err(error("C_CAPTURE_OVERRUN: a queued stop exhausted its own budget"))
        }
        Ok(())
    }
    pub fn can_call(&self,tid:i32)->Result<()>{
        if self.current.as_ref().is_some_and(|h|matches!(h.event.data,Some((Info::Signal|Info::Syscall,_)))){
            return Err(error("C_CALL_SCOPE: leave the signal or syscall event before calling a target function"))
        }
        if self.frame_index.is_some(){
            return Err(error("C_CALL_SCOPE: leave aidbg_frame before calling a target function"))
        }
        if self.pause.as_ref().is_some_and(|p|p.mode!=PauseScope::One) {
            return Err(error("C_CALL_SCOPE: target calls are forbidden in some and all pauses"))
        }
        if self.held() && (self.selected!=Some(tid) || !self.queue.is_empty()){
            return Err(error("C_CALL_SCOPE: c_run.tid must match the only stopped thread"))
        }
        self.check()
    }
    pub fn clear_frame(&mut self){self.frames.clear();self.stack.clear();self.frame_index=None;self.registers=None;self.entry_regs=None;}
    fn remember(&mut self,tid:i32,identity:u64)->Result<()> {
        if *self.identities.entry(tid).or_insert(identity)!=identity {
            return Err(error(format!("C_THREAD_STALE: thread {tid} was replaced during this task")))
        }
        Ok(())
    }
    fn select(&mut self,tid:Option<i32>){
        self.selected=tid;
        self.stack.clear();
        self.frame_index=None;
        self.registers=None;
        self.entry_regs=None;
    }
    fn check_member(&self,s:&mut State,tid:i32)->Result<()>{
        let expected=if let Some(p)=&self.pause{
            let index=p.token.tids.iter().position(|t|*t==tid)
                .ok_or_else(||error(format!("C_PAUSE_MEMBER: thread {tid} was not acquired by this pause")))?;
            p.token.identities()[index]
        }else if let Some(hit)=&self.current && hit.token.tid==tid{
            if s.target_mut()?.live()?.c_stop(tid)!=Some(hit.token){return Err(error("C_STOP_STALE: the hit changed"))}
            hit.token.identity
        }else{return Err(error("C_LOCAL_SCOPE: select a member of the active pause"))};
        if s.target_mut()?.inspect_identity(tid)?!=expected{return Err(error("C_THREAD_STALE: member changed"))}
        Ok(())
    }
    fn frame(&mut self,s:&mut State,tid:i32,float:bool,deadline:Instant)->Result<Arc<target::CFrame>>{
        if let Some(frame)=self.frames.get(&tid){return Ok(frame.clone())}
        let frame=s.target_mut()?.live()?.capture_c_frame(tid,float,deadline)?;
        self.frames.insert(tid,frame.clone());
        Ok(frame)
    }
}

fn positive(raw:u64)->Result<i32>{
    i32::try_from(raw).ok().filter(|n|*n>0).ok_or_else(||error("C_PAUSE_SCOPE: expected a positive Linux TID"))
}
impl Task {
    fn pause(&mut self,s:&mut State,mode:PauseScope,args:&[u64])->Result<()> {
        if self.scope.held() || self.scope.probe.is_some(){return Err(error("C_PAUSE_SCOPE: nested pause"))}
        let (&timeout,ids)=args.split_last().ok_or("C_PAUSE_SCOPE: missing timeout")?;
        if !(1..=750).contains(&timeout){return Err(error("C_PAUSE_SCOPE: timeout must be 1..750 ms"))}
        let tids=ids.iter().map(|&v|positive(v)).collect::<Result<Vec<_>>>()?;
        if tids.iter().copied().collect::<BTreeSet<_>>().len()!=tids.len(){
            return Err(error("C_PAUSE_SCOPE: duplicate TID in some()"))
        }
        let start=Instant::now();
        let deadline=s.c.pauses.deadline(start,Duration::from_millis(timeout))?;
        let scope=match mode{PauseScope::One=>"one",PauseScope::Some=>"some",PauseScope::All=>"all"};
        self.scope.pauses.scope=Some(scope);
        self.scope.pauses.timeout_ms=timeout;
        self.scope.pauses.requests+=1;
        self.scope.pauses.members.clear();
        s.c.next_scope+=1;
        let id=s.c.next_scope;
        for &tid in &tids {
            let identity=s.target_mut()?.inspect_checked_identity(tid)
                .map_err(|_|error(format!("C_THREAD_STALE: thread {tid} is unavailable")))?;
            self.scope.remember(tid,identity)?;
        }
        let cancel=self.cancel.clone();
        let shutdown=s.cancelled.clone();
        let check=|| {
            if cancel.load(Ordering::Acquire) || shutdown.load(Ordering::Acquire){
                return Err(error("C_CANCELLED: pause acquisition cancelled"))
            }
            deadline.expired("acquisition")
        };
        let live=s.target_mut()?.live()?;
        live.check_c_control(false)?;
        let selected=if mode==PauseScope::All{None}else{Some(tids)};
        let previous=live.stopped_tids();
        self.phase("handling");
        let token=match live.pause_scope(id,selected,deadline.work(),&check){
            Ok(p)=>p,
            Err(e)=>{
                let elapsed=s.c.pauses.finish(start);
                self.scope.pauses.total_us+=elapsed;
                self.scope.pauses.longest_us=self.scope.pauses.longest_us.max(elapsed);
                deadline.expired("acquisition")?;
                return Err(error(format!("C_PAUSE_ACQUIRE: {e}")))
            }
        };
        let tid=if mode==PauseScope::One {token.tids.first().copied()}else{None};
        self.scope.pauses.members=token.tids.clone();
        self.scope.pauses.new_stops+=token.tids.iter().filter(|t|!previous.contains(t)).count() as u64;
        self.scope.pauses.outstanding=token.tids.len();
        self.scope.pause=Some(Pause{token,mode,since:start,deadline});
        self.scope.select(tid);
        check()?;
        for i in 0..self.scope.pauses.members.len() {
            let member=self.scope.pauses.members[i];
            let identity=self.scope.pause.as_ref().unwrap().token.identities()[i];
            self.scope.remember(member,identity)?;
        }
        deadline.expired("acquisition")?;
        self.scope.pauses.entered+=1;
        for &tid in &self.scope.pauses.members {
            audit::record(||Event::Scope{script:self.id,scope:id,tid,state:"acquired"});
        }
        self.resume(1)
    }

    fn arm(&mut self,s:&mut State,sites:Vec<Site>,window:Window,args:Vec<u64>,pos:u32)->Result<()>{
        if window==Window::Milliseconds && !(1..=10000).contains(&args[0]){return Err(error("C_WAIT_TIMEOUT: choose 1..10000 ms for this group"))}
        if self.scope.probe.is_some() || self.scope.held(){return Err(error("C_CONTROL: nested observation"))}
        self.phase("arming");
        let plan=self.plan.as_ref().ok_or("missing compiled program")?.clone();
        let source=s.target.as_ref().ok_or_else(no_target)?.type_source();
        self.jobs.submit(move||driver::Reply::Group(plan.group(source,sites,window,args,pos)))
    }

    pub(super) fn install(&mut self,s:&mut State,group:prepare::BoundGroup)->Result<()>{
        self.guard(s)?;
        let prepare::BoundGroup{symbols,entries,bindings,timeout,window,position:pos}=group;
        for entry in &entries {
            if let target::CProbe::Point{tids,..}=entry {
                if !tids.is_empty() && self.tid.is_some_and(|tid|!tids.contains(&tid)){
                    return Err(error("C_CONTROL: tid(...) excludes the thread selected by c_run.tid"))
                }
                for &tid in tids {
                    let identity=s.target_mut()?.inspect_checked_identity(tid)
                        .map_err(|_|error(format!("C_THREAD_STALE: thread {tid} is unavailable")))?;
                    self.scope.remember(tid,identity)?;
                }
            }
        }
        let target=s.target.as_ref().ok_or_else(no_target)?;
        bindings.validate(target)?;
        let id=s.shared.point_id()?;
        let line=self.text.as_bytes().iter().take(pos as usize).filter(|&&c|c==b'\n').count() as u64+1;
        let start=Instant::now();
        let deadline=s.c.pauses.deadline(start,HIT_LIMIT)?;
        s.c.gate.set(true);
        let live=s.target_mut()?.live()?;
        let initial=live.c_initial();
        // Retain the ID before changing hardware. A failed post-commit release
        // must still be followed by removal on the cleanup path.
        let probe=self.scope.probe.insert(Probe{id,symbols,entries,bindings,until:start,timeout,window,timed_out:false,initial,line});
        let result=live.arm_c_group(id,&probe.entries,self.tid,&probe.bindings,deadline.work(),&||self.cancel.load(Ordering::Acquire));
        self.scope.pauses.install_us+=s.c.pauses.finish(start);
        s.c.gate.set(false);
        result.map_err(|e|error(format!("C_ARM: {e}")))?;
        deadline.expired("probe installation")?;
        let p=self.scope.probe.as_mut().unwrap();
        let armed=Instant::now();
        self.scope.hits.armed_at=Some(armed);
        p.until=armed.checked_add(timeout).ok_or("C_WAIT_TIMEOUT: duration too large")?;
        let ms=timeout.as_nanos().div_ceil(1_000_000) as u64;
        self.round+=1;
        audit::record(||Event::Action{script:self.id,line,action:"armed",tid:self.tid,probe:Some(id.into()),detail:Some(p.symbols.join(", "))});
        self.journal.event(json!({"kind":"armed","sites":p.symbols,"round":self.round,"tid":self.tid,"remaining_ms":ms}))?;
        self.phase("waiting");
        Ok(())
    }

    fn deliver(&mut self,s:&mut State,hit:Hit)->Result<()>{
        let (tid,identity)=(hit.token.tid,hit.token.identity);
        self.scope.select(Some(tid));
        self.scope.current=Some(hit);
        self.scope.remember(tid,identity)?;
        self.scope.check()?;
        self.guard(s)?;
        let startup=self.scope.probe.as_ref().is_some_and(|p|p.initial.is_some());
        let target=s.target.as_ref().ok_or_else(no_target)?;
        self.scope.probe.as_ref().unwrap().bindings.validate_hit(target,startup)
            .map_err(|e|error(format!("C_PROGRAM_STALE: {e}")))?;
        self.scope.check()?;
        if self.scope.hits.delivered>=4096 {return Err(error("C_LIMIT: observation reached 4096 hits"))}
        self.scope.hits.delivered+=1;
        let current=self.scope.current.as_mut().unwrap();
        if matches!(current.event.data,Some((Info::Watch,_))){
            self.scope.hits.watch_pc=Some(if cfg!(target_arch="x86_64"){"after_access"}else{"at_access"});
        }
        if current.event.retained{self.scope.hits.retained_signals+=1;}
        current.delivered=true;
        current.record(self.id,"delivered");
        self.phase("handling");
        self.resume(1)
    }
    fn release_hit(&mut self,s:&mut State,hit:Hit)->Result<()> {
        let result=s.target_mut()?.live()?.finish_c_hit(hit.token);
        if let Err(e)=result{
            hit.record(self.id,"recovering");
            self.scope.queue.push_front(hit);
            return Err(e)
        }
        hit.record(self.id,"released");
        self.scope.hits.discarded+=u64::from(!hit.delivered)+hit.concurrent.len() as u64;
        let elapsed=s.c.pauses.finish(hit.token.observed);
        self.scope.hits.total_us+=elapsed;
        self.scope.hits.longest_us=self.scope.hits.longest_us.max(elapsed);
        Ok(())
    }

    pub(super) fn settled_pause(&mut self,s:&mut State){
        let Some((id,since))=self.scope.releasing.take() else{return};
        let elapsed=s.c.pauses.finish(since);
        self.scope.pauses.total_us+=elapsed;
        self.scope.pauses.longest_us=self.scope.pauses.longest_us.max(elapsed);
        self.scope.pauses.outstanding=0;
        for &tid in &self.scope.pauses.members {
            audit::record(||Event::Scope{script:self.id,scope:id,tid,state:"released"});
        }
    }

    fn release_current(&mut self,s:&mut State)->Result<()> {
        self.scope.clear_frame();
        self.scope.select(None);
        if let Some(hit)=self.scope.current.take(){self.release_hit(s,hit)?;}
        if let Some(pause)=self.scope.pause.take(){
            let id=pause.token.id;
            let result=s.target_mut()?.live()?.release_scope(pause.token);
            self.scope.releasing=Some((id,pause.since));
            if let Err(e)=result {
                for &tid in &self.scope.pauses.members {
                    audit::record(||Event::Scope{script:self.id,scope:id,tid,state:"recovering"});
                }
                return Err(e)
            }
            self.settled_pause(s);
            if Instant::now()>=pause.deadline.at{pause.deadline.expired("release")?}
        }
        Ok(())
    }
    pub fn close(&mut self,s:&mut State)->Result<()> {
        if self.stamp!=Stamp::current(s) {
            self.scope.forget();
            return Ok(())
        }
        let mut result=Ok(());
        if let Some(p)=self.scope.probe.take(){
            let start=Instant::now();
            s.c.gate.set(true);
            let counts=s.target.as_ref().and_then(|t|match t{Target::Live(live)=>Some((live.c_syscall_counts(p.id),live.c_return_counts(p.id))),_=>None});
            result=s.target_mut().and_then(Target::live).and_then(|live|live.disarm_c_group(p.id));
            self.scope.pauses.remove_us+=s.c.pauses.finish(start);
            audit::record(||Event::Action{script:self.id,line:p.line,action:"removed",tid:self.tid,probe:Some(p.id.into()),detail:result.as_ref().err().map(ToString::to_string)});
            if result.is_err() && matches!(s.target.as_ref(),Some(Target::Live(t)) if t.has_c_group(p.id)) {
                self.scope.probe=Some(p);
                return result
            }
            self.scope.hits.finish_window();
            if let Some((counts,ret))=counts{
                self.scope.hits.return_entries+=ret.entered;
                self.scope.hits.returns+=ret.returned;
                self.scope.hits.unreturned+=ret.entered.saturating_sub(ret.returned);
                self.scope.hits.return_internal_us+=ret.internal_us;
                self.scope.hits.syscall_stops+=counts.stops;
                self.scope.hits.unpaired_syscalls+=counts.unpaired;
                self.scope.hits.filtered_us+=counts.filtered_us;
            }
        }
        result=result.and(self.release_current(s));
        for hit in std::mem::take(&mut self.scope.queue) {
            result=result.and(self.release_hit(s,hit));
        }
        if matches!(self.role,Some(Role::Observer | Role::Exclusive)) {
            s.c.gate.set(self.scope.held());
        }
        result
    }

    pub fn ready(&mut self,s:&mut State)->Result<bool>{
        self.scope.check()?;
        if let Some(probe)=&self.scope.probe{s.target_mut()?.live()?.check_c_group(probe.id)?;}
        if let Some(until)=self.scope.sleeping {
            if Instant::now()<until{return Ok(false)}
            self.scope.sleeping=None;
            self.phase("running");
            self.resume(0)?;
        }
        if self.scope.waiting() {
            let probe=self.scope.probe.as_mut().unwrap();
            if Instant::now()<probe.until {return Ok(false)}
            if matches!(probe.window,Window::Timeout{..}) {
                // No active thread belongs to the timeout arm. Keep the
                // probes installed until the block breaks or returns.
                probe.timed_out=true;
                self.phase("running");
                self.resume(1)?;
                return Ok(true)
            }
            self.close(s)?;
            self.phase("running");
            self.resume(0)?;
        }
        Ok(true)
    }
    fn next(&mut self,s:&mut State)->Result<()>{
        let probe=self.scope.probe.as_mut().ok_or("C_HIT_SCOPE: no active listener")?;
        if probe.timed_out {
            probe.timed_out=false;
            probe.until=Instant::now().checked_add(probe.timeout).ok_or("C_WAIT_TIMEOUT: duration too large")?;
        }else{
            // Multiple debug registers can fire on one physical stop.
            let active=self.scope.current.as_mut().ok_or("C_HIT_SCOPE: no active hit")?;
            if active.event.retained{
                self.close(s)?;
                self.phase("running");
                return self.resume(0)
            }
            if let Some(event)=active.concurrent.pop_front(){
                active.event=event;
                active.delivered=false;
                let hit=self.scope.current.take().unwrap();
                return self.deliver(s,hit)
            }
            self.release_current(s)?;
        }
        let until=self.scope.probe.as_ref().unwrap().until;
        if let Some(hit)=self.scope.queue.pop_front_if(|hit|hit.token.observed<until){return self.deliver(s,hit)}
        s.c.gate.set(self.scope.held());
        self.phase("waiting");
        self.ready(s).map(|_|())
    }

    pub fn control(&mut self,s:&mut State,op:Control,args:Vec<u64>,pos:u32)->Result<()>{
        self.guard(s)?;
        self.scope.check()?;
        match op {
            Control::Monotonic=>{
                static CLOCK:std::sync::LazyLock<Instant>=std::sync::LazyLock::new(Instant::now);
                self.resume(CLOCK.elapsed().as_millis() as u64)
            }
            Control::Sleep=>{
                if self.scope.held() || self.scope.probe.is_some() || self.scope.releasing.is_some(){
                    return Err(error("C_CONTROL: leave the pause or event block before sleeping"))
                }
                if args[0]>10_000_000_000{return Err(error("C_LIMIT: maximum debugger sleep is 10 seconds"))}
                self.scope.sleeping=Some(Instant::now()+Duration::from_nanos(args[0]));
                self.phase("sleeping");
                Ok(())
            }
            Control::Gdb(query)=>{
                let text=self.plan.as_ref().and_then(|p|p.queries.get(&query)).ok_or("missing prepared query")?.clone();
                self.print_result(&text,0)
            }
            Control::Wait{sites,window}=>self.arm(s,sites,window,args,pos),
            Control::Threads=>self.threads(s,false),
            Control::ShowThreads=>self.threads(s,true),
            Control::ShowSignals(filter)=>{
                let text=s.target_mut()?.live()?.signal_info(filter.as_deref())?;
                self.print_result(&text,0)
            }
            Control::Item(kind)=>self.item(kind),
            Control::Advance=>self.advance_iter(),
            Control::EndIter=>{
                self.scope.cursors.pop().ok_or("C_ITER: no current iterator")?;
                self.resume(0)
            }
            Control::Unframe=>{self.scope.frame_index=None;self.scope.registers=None;self.resume(0)}
            Control::Pause(mode)=>self.pause(s,mode,&args),
            Control::Select=>{
                let tid=positive(args[0])?;
                if self.scope.selected.is_some(){return Err(error("C_PAUSE_MEMBER: another member is selected"))}
                self.scope.check_member(s,tid)?;
                self.scope.select(Some(tid));
                self.resume(0)
            }
            Control::Unselect=>{self.scope.select(None);self.resume(0)}
            Control::Next=>self.next(s),
            Control::Leave=>{self.close(s)?;self.phase("running");self.resume(0)}
            Control::Hit(index)=>{
                if self.scope.probe.as_ref().is_some_and(|p|p.timed_out){return self.resume(0)}
                let hit=self.scope.current.as_ref().ok_or("C_HIT_SCOPE: no active hit")?;
                self.resume((hit.event.index==index) as u64)
            }
            read=>{
                let tid=self.scope.selected.ok_or("C_LOCAL_SCOPE: select a member with aidbg_thread(tid) { ... }")?;
                self.scope.check_member(s,tid)?;
                let deadline=self.scope.work_deadline().ok_or("missing stop deadline")?;
                match read {
                    Control::Tid=>self.resume(tid as u64),
                    Control::Frames{names,source}=>{
                        use target::StackDetail::*;
                        let detail=if source{Lines}else if names{Names}else{Registers};
                        self.walk(s,tid,deadline,Walk::Iterate(args[0] as usize,detail))
                    }
                    Control::Frame(name)=>self.walk(s,tid,deadline,Walk::Select{index:args[0] as usize,name}),
                    Control::ShowRegisters(names)=>self.show_registers(s,tid,names),
                    Control::ShowVariables{arguments}=>{
                        let frame=self.scope.selected_frame(s,tid,true,deadline)?;
                        let query=s.target_mut()?.live()?.c_frame_values(frame,deadline);
                        self.jobs.submit(move||driver::Reply::Variables(query().map(|f|aidbg_gdb::format_variables(&f,arguments,None)+"\n")))
                    }
                    Control::Arg=>{
                        #[cfg(target_arch="x86_64")]
                        let names=["rdi","rsi","rdx","rcx","r8","r9"];
                        #[cfg(target_arch="aarch64")]
                        let names=["x0","x1","x2","x3","x4","x5","x6","x7"];
                        let name=names.get(args[0] as usize).ok_or_else(||error(format!(
                            "C_REGISTER: aidbg_arg expects an integer/pointer argument register index in 0..{}. Use target_local for named arguments.",names.len()-1)))?;
                        let word=self.scope.register(s,tid,name)?;
                        self.resume(word)
                    }
                    Control::Reg(name)=>{
                        let word=self.scope.register(s,tid,&name)?;
                        self.resume(word)
                    }
                    Control::Capture{key,name,..}=>{
                        let plan=self.plan.as_ref().unwrap();
                        if self.scope.current.is_some() && self.scope.frame_index.is_none() && let Some(location)=plan.entry_registers.get(&key) {
                            if self.scope.entry_regs.is_none() {
                                let float=plan.entry_registers.values().any(|r|r.floating());
                                self.scope.entry_regs=Some(s.target_mut()?.live()?.capture_c_registers(tid,float,deadline)?);
                            }
                            let bytes=location.read(self.scope.entry_regs.as_ref().unwrap())
                                .map_err(|e|error(format!("C_LOCAL_UNAVAILABLE: {name}: {e}")))?;
                            self.scope.hits.register_values+=1;
                            return Ok(self.vm.as_mut().ok_or("missing C frame")?.resume_capture(bytes)?)
                        }
                        if self.scope.current.is_some(){self.scope.hits.frame_values+=1;}
                        let binding=plan.frames.get(&key).ok_or("missing frame plan")?.clone();
                        let float=plan.frames.values().any(|p|p.floating());
                        let frame=self.scope.selected_frame(s,tid,float,deadline)?;
                        let query=s.target_mut()?.live()?.c_local(frame,binding,deadline);
                        self.jobs.submit(move||driver::Reply::Capture(query().map_err(|e|error(format!("C_LOCAL_UNAVAILABLE: {name}: {e}")))))
                    }
                    Control::Backtrace|Control::ShowTrace(_)=>{
                        let show=matches!(read,Control::ShowTrace(_));
                        let n=if let Control::ShowTrace(n)=read{n as u64}else{args[0]};
                        if !(1..=64).contains(&n){return Err(error("aidbg_bt expects 1..64 frames"))}
                        self.walk(s,tid,deadline,Walk::Print{limit:n as usize,gdb:show})
                    }
                    _=>unreachable!(),
                }
            }
        }
    }
}

impl Scope {
    fn forget(&mut self) {
        self.hits.finish_window();
        self.probe=None;self.current=None;self.queue.clear();self.pause=None;self.releasing=None;
        self.select(None);self.clear_frame();self.pauses.outstanding=0;
    }
}

impl State {
    /// Claim the exact observation before the worker considers releasing it.
    pub(in crate::script::session) fn claim_c_hit(&mut self,owner:u32,stop:CStop,cause:Cause<'_>)->bool{
        let Some(id)=self.c.tasks.values().find(|t|t.scope.probe.as_ref().is_some_and(|p|p.id==owner)).map(|t|t.id) else{return false};
        let mut task=self.c.tasks.remove(&id).unwrap();
        let _call=audit::enter(task.audit.clone());
        let p=task.scope.probe.as_ref().unwrap();
        // Once the single requested event is being handled, any other
        // simultaneous stops are owned only for release, never for delivery.
        let consumed=p.window.once() && task.scope.current.is_some();
        let eligible=!consumed && stop.observed<p.until && !p.timed_out && task.failure.is_none();
        task.scope.hits.observed+=1;
        self.c.gate.set(true);
        let limit=self.c.pauses.deadline(stop.observed,HIT_LIMIT);
        let deadline=limit.as_ref().copied().unwrap_or(Deadline{at:stop.observed,duty:true});
        let sample=cause.sample(p);
        let existing=task.scope.current.iter_mut().chain(task.scope.queue.iter_mut()).find(|h|h.token==stop);
        let result=if let Some(existing)=existing{
            sample.map(|event|existing.concurrent.push_back(event))
        }else{
        let (event,issue)=match sample{Ok(v)=>(v,None),Err(e)=>(Default::default(),Some(e))};
        let hit=Hit{probe:owner,token:stop,event,concurrent:VecDeque::new(),deadline,delivered:false};
        hit.record(id,"observed");
        if let Some(issue)=issue {
            task.scope.queue.push_back(hit);
            Err(issue)
        }else if !eligible {
            // The rest of this physical stop can include more debug slots.
            // Keep ownership through cleanup, or until a continuous
            // timer branch starts another window.
            task.scope.queue.push_back(hit);
            Ok(())
        }else if let Err(e)=limit {
            task.scope.queue.push_back(hit);
            Err(e)
        }else if task.scope.current.is_none() {
            task.deliver(self,hit)
        }else if task.scope.queue.is_empty() {
            task.scope.queue.push_back(hit);
            Ok(())
        }else{
            task.scope.hits.overruns+=1;
            task.scope.queue.push_back(hit);
            Err(error("C_CAPTURE_OVERRUN: multiple pending hits. Narrow the observation with tid."))
        }
        };
        if let Err(e)=result {task.fail("failed",e.to_string())}
        if !task.scope.held(){self.c.gate.set(false)}
        self.c.tasks.insert(id,task);
        true
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_stops_and_presented_hits_share_one_rolling_budget(){
        let mut session=Session::default();
        session.pauses.charge(Duration::from_millis(70));
        assert!(session.charge_internal(Duration::from_millis(22)));
        let start=Instant::now();
        let next=session.pauses.deadline(start,HIT_LIMIT).unwrap();
        assert_eq!(next.at-start,Duration::from_millis(8));
        assert!(!session.charge_internal(Duration::from_millis(8)));
        assert!(session.pauses.deadline(start,HIT_LIMIT).is_err());
        session.pauses.recent.front_mut().unwrap().0-=Duration::from_secs(2);
        assert_eq!(session.pauses.remaining(),Duration::from_millis(70));
    }

    #[test]
    fn cannot_rebind_a_numeric_tid_in_a_later_block() {
        let mut scope=Scope::default();
        scope.remember(87,9).unwrap();
        scope.clear_frame();
        scope.remember(87,9).unwrap();
        scope.remember(88,10).unwrap();
        assert!(scope.remember(87,11).unwrap_err().to_string().contains("C_THREAD_STALE"));
        assert_eq!(scope.identities[&87],9);
    }
}
