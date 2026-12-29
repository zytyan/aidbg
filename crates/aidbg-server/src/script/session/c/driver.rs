//! Execution and ownership transfers. Only the trace worker can bind a
//! program, issue an inferior call, publish definitions, or release a stop.
use super::*;
use std::sync::mpsc;

pub(super) enum Reply {
    Slice(Box<aidbg_c::Execution>,storage::Output,aidbg_c::Result<Step>),
    Capture(Result<Vec<u8>>),
    Variables(Result<String>),
    Group(Result<prepare::BoundGroup>),
    Frames(Result<Vec<target::CStackFrame>>,control::Walk),
}
type Job=Box<dyn FnOnce()+Send>;
#[derive(Default)]
pub(super) struct Jobs {
    sender:Option<mpsc::SyncSender<Job>>,
    receiver:Option<oneshot::Receiver<Reply>>,
}
impl Jobs {
    fn start(&mut self,wake:Arc<Wake>)->Result<()>{
        let (sender,receiver)=mpsc::sync_channel::<Job>(1);
        let log=audit::current_log();
        let call=audit::current_call();
        static LIMIT:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(48);
        let permit=LIMIT.try_acquire().map_err(|_|error("C_LIMIT: too many unfinished execution jobs"))?;
        thread::Builder::new().name("aidbg-c-read".into()).spawn(move||{
            let _permit=permit;
            if let Some(log)=log{audit::install(log)}
            let _scope=audit::enter(call);
            for job in receiver {
                let _=std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                wake.notify();
            }
        })?;
        self.sender=Some(sender);
        Ok(())
    }
    pub fn submit(&mut self,job:impl FnOnce()->Reply+Send+'static)->Result<()>{
        if self.receiver.is_some(){return Err(error("duplicate C read job"))}
        let (tx,rx)=oneshot::channel();
        let job=move||{
            let result=job();
            let _=tx.send(result);
        };
        self.sender.as_ref().ok_or("missing C read worker")?.try_send(Box::new(job)).map_err(|_|error("C read worker unavailable"))?;
        self.receiver=Some(rx);
        Ok(())
    }
}

impl Task {
    pub fn resume(&mut self,word:u64)->Result<()> {
        Ok(self.vm.as_mut().ok_or("missing C frame")?.resume(word)?)
    }
    pub fn print_result(&mut self,text:&str,result:u64)->Result<()> {
        let stats=&mut self.vm.as_mut().ok_or("missing C frame")?.stats;
        stats.output_bytes+=text.len() as u64;
        if stats.output_bytes>MAX_OUTPUT as u64{return Err(error("C_LIMIT: output exceeds 1 MiB"))}
        self.output.write(aidbg_c::Stream::Out,text.as_bytes());
        self.resume(result)
    }
    fn bind(&mut self,s:&mut State,compiled:Compiled)->Result<()>{
        let start=Instant::now();
        self.phase("binding");
        let Compiled{text,plan,mut next}=compiled;
        self.text=text;
        plan.record(self.id);
        self.guard(s)?;
        if self.revision!=s.c.revision || plan.namespace.is_some_and(|r|r!=s.c_types.revision()) {
            return Err(error("C_PROGRAM_STALE: definitions changed during compilation"))
        }
        if let Some(reason)=&s.c.quarantined{return Err(error(reason.clone()))}
        s.c.admit(&self.attempt,plan.role)?;
        self.role=Some(plan.role);
        if let Some(target)=&s.target{
            plan.dependencies.validate(target).map_err(|e|error(format!("C_PROGRAM_STALE: {e}")))?;
            if let Target::Live(live)=target {
                if live.cleanup_deadline().is_some(){return Err(error("C_TARGET_BUSY: recovery pending"))}
                if plan.role!=Role::Reader {
                    live.check_c_control(plan.waits || !plan.code.requires_thread() && !plan.shared)?;
                }
            }
        }
        let p=&plan.code;
        if p.has_main(){
            self.jobs.start(s.wake.clone())?;
            let shared=if plan.shared {
                let start=Instant::now();
                self.guard(s)?;
                let m=storage::prepare(s)?;
                self.map_us=start.elapsed().as_micros() as u64;
                Some(m)
            }else{storage::reservation(s)};
            self.reader=s.target.as_ref().map(Target::c_reader).transpose()?;
            let bindings=aidbg_c::Bindings{shared,imports:plan.imports.clone()};
            if plan.shared {self.window=Some(s.target_mut()?.live()?.c_window(self.cancel.clone())?)}
            let store=self.window.as_ref();
            let mut memory=storage::Memory{reader:self.reader.as_ref(),store,output:&mut self.output,
                gate:None,epoch:0,cancel:&self.cancel,deadline:None};
            self.vm=Some(Box::new(aidbg_c::Execution::start(p.clone(),&mut next,&bindings,&mut memory)?));
        }
        self.guard(s)?;
        if !next.same(&s.c.defs){
            if plan.role!=Role::Exclusive{return Err(error("C_ADMISSION: unexpected published definition"))}
            let old=s.c.defs.names().into_iter().collect::<BTreeSet<_>>();
            self.published=next.names().into_iter().filter(|n|!old.contains(n)).collect();
            if !p.has_main(){s.c.frames.clone_from(&plan.frames)}
            s.c.defs=next;
            s.c.revision+=1;
        }
        self.bind_us=start.elapsed().as_micros() as u64;
        self.plan=Some(plan);
        self.phase("running");
        self.record(s,"started");
        Ok(())
    }

    fn slice(&mut self,s:&mut State)->Result<()>{
        let plan=self.plan.as_ref().ok_or("missing C program")?;
        let deadline=self.scope.work_deadline();
        let budget=deadline.map_or(Duration::from_millis(1),|d|d.saturating_duration_since(Instant::now()).min(Duration::from_micros(500)));
        let epoch=s.target.as_ref().map_or(0,Target::memory_epoch);
        if plan.shared {storage::verify(s)?}
        // Slices never borrow the trace owner. Even the exclusive task only
        // receives a checked view of its local side of shared storage.
        let window=self.window.clone();
        let mut vm=self.vm.take().ok_or("missing C frame")?;
        let reader=self.reader.clone();
        let cancel=self.cancel.clone();
        let gate=(self.role==Some(Role::Reader)).then(||s.c.gate.clone());
        let mut output=std::mem::take(&mut self.output);
        self.jobs.submit(move||{
            let mut memory=storage::Memory{reader:reader.as_ref(),store:window.as_ref(),output:&mut output,
                cancel:&cancel,gate:gate.as_deref(),deadline,epoch};
            let step=vm.advance(&mut memory,budget);
            Reply::Slice(vm,output,step)
        })
    }

    fn advance(&mut self,s:&mut State)->Result<bool>{
        if let Some(rx)=&mut self.checking {
            let checked=match rx.try_recv(){
                Ok(result)=>result,
                Err(oneshot::error::TryRecvError::Empty)=>return Ok(false),
                Err(_)=>return Err(error("C_COMPILE: checker stopped")),
            };
            self.compile_us=self.since.elapsed().as_micros() as u64;
            self.checking=None;
            self.bind(s,checked?)?;
            if self.vm.is_none(){return Ok(true)}
        }
        if !self.ready(s)?{return Ok(false)}
        self.guard(s)?;
        let step=if let Some(rx)=self.jobs.receiver.as_mut(){
            let reply=match rx.try_recv(){
                Ok(result)=>result,
                Err(oneshot::error::TryRecvError::Empty)=>return Ok(false),
                Err(_)=>return Err(error("C_JOB: read worker stopped")),
            };
            self.jobs.receiver=None;
            match reply {
                Reply::Group(result)=>{
                    self.install(s,result?)?;
                    return Ok(false)
                }
                Reply::Frames(result,action)=>{
                    self.walked(result?,action)?;
                    s.wake.notify();
                    return Ok(false)
                }
                Reply::Capture(result)=>{
                    self.vm.as_mut().ok_or("missing C frame")?.resume_capture(result?)?;
                    s.wake.notify();
                    return Ok(false)
                }
                Reply::Variables(result)=>{
                    self.print_result(&result?,0)?;
                    s.wake.notify();
                    return Ok(false)
                }
                Reply::Slice(vm,output,step)=>{
                    self.vm=Some(vm);self.output=output;
                    step.map_err(|e|error(e.diagnostic(&self.text)))?
                }
            }
        }else{
            self.slice(s)?;
            return Ok(false)
        };
        self.scope.check()?;
        match step {
            Step::Done(value)=>{
                if self.role==Some(Role::Reader) && let Some(target)=&s.target {
                    self.plan.as_ref().ok_or("missing C program")?.dependencies.validate(target)
                        .map_err(|e|error(format!("C_PROGRAM_STALE: {e}")))?;
                }
                self.rc=Some(value);
                return Ok(true)
            }
            Step::Yield=>(),
            Step::Call{index,values}=>self.dispatch(s,index,values)?,
            Step::Control{op,args,position}=>{
                self.control(s,op,args,position).map_err(|e|{
                    let text=e.to_string();
                    let (code,detail)=text.split_once(": ").unwrap_or(("C_CONTROL",text.as_str()));
                    let detail=if code.starts_with("C_"){detail}else{&text};
                    let prefix=if code.starts_with("C_"){code}else{"C_CONTROL"};
                    error(format!("{prefix}: {}",aidbg_c::Error::new("C_CONTROL",position,detail).detail(&self.text)))
                })?;
            }
        }
        if !self.scope.held(){self.output.collect(&mut self.journal,false)?}
        if self.jobs.receiver.is_none() && self.native.is_none() && !self.scope.waiting() && self.scope.sleeping.is_none(){s.wake.notify()}
        Ok(false)
    }

    fn dispatch(&mut self,s:&mut State,index:usize,values:Vec<u64>)->Result<()> {
        self.guard(s)?;
        if self.role!=Some(Role::Exclusive){return Err(error("C_ADMISSION: native call without exclusive ownership"))}
        let tid=self.tid.ok_or("C_THREAD_REQUIRED: provide c_run.tid")?;
        let identity=self.identity.ok_or("C_THREAD_STALE")?;
        let plan=self.plan.as_ref().ok_or("missing C program")?;
        let function=&plan.code.functions[index];
        let address=plan.functions[index];
        let args=values.into_iter().zip(&function.params).map(|(word,ty)|{
            let kind=ty.name();
            Ok(target::api::Argument{kind:kind.to_owned(),bytes:Bytes(word.to_le_bytes()[..scalar_width(kind)?].to_vec())})
        }).collect::<Result<Vec<_>>>()?;
        let deadline=self.scope.work_deadline().unwrap_or(self.work_until).min(self.work_until);
        let started=Arc::new(AtomicBool::new(false));
        let permit=aidbg_engine::script::session::inferior::CDispatch {
            cancel:self.cancel.clone(), shutdown:s.cancelled.clone(), deadline, started:started.clone(),
            dependencies:plan.dependencies.clone(),
        };
        let target=s.target_mut()?;
        plan.dependencies.validate(target)?;
        self.scope.can_call(tid)?;
        if self.cancel.load(Ordering::Acquire){return Err(error("C_CANCELLED: native call not started"))}
        let call=Native{tid,identity,address,name:function.name.clone(),since:Instant::now(),started,counted:false};
        target.inspect_call(target::api::CallArgs{tid,address:VAddr(address),returns:function.returns.name().into(),
            fixed:Some(args.len() as u32),variadic:false,args},permit)?;
        s.calling.store(true,Ordering::Release);
        self.native=Some(call);
        self.phase("preparing_call");
        self.account_dispatch();
        Ok(())
    }
    fn account_dispatch(&mut self) {
        if let Some(call)=&mut self.native && !call.counted && call.started.load(Ordering::Acquire) {
            call.counted=true;
            self.dispatched+=1;
            self.record_call(self.native.as_ref().unwrap(),"dispatch");
            self.phase("calling");
        }
    }
    fn record_call(&self,call:&Native,state:&'static str){
        audit::record(||Event::CCall{script:self.id,execution:self.id,context:self.round,tid:call.tid,identity:call.identity,
            function:call.name.clone(),address:call.address,state,elapsed_us:call.since.elapsed().as_micros() as u64});
    }
    fn record(&self,s:&State,state:&'static str){
        audit::record(||{
            let stats=self.vm.as_ref().map(|vm|vm.stats).unwrap_or_default();
            Event::CExecution{script:self.id,site:0,unit:self.plan.as_ref().map_or(0,|p|p.code.id()),
                execution:self.id,context:self.round,tid:self.tid,state,bind_us:self.bind_us,map_us:self.map_us,
                vm_us:stats.elapsed.as_micros() as u64,reads:stats.remote_reads,bytes:stats.remote_bytes,
                logical_reads:stats.logical_reads,fallback_reads:stats.fallback_reads,yields:stats.yields,
                shared_read:stats.shared_read,shared_written:stats.shared_written,calls:self.completed,
                ops:stats.instructions,statics:s.c.defs.bytes(),output_bytes:stats.output_bytes,output_us:stats.output_time.as_micros() as u64}
        });
    }

    fn check_limits(&self,s:&State)->Result<()>{
        self.stamp.check(s)?;
        self.scope.check()?;
        if self.waiting_since.is_none() && Instant::now()>=self.work_until{return Err(error("C_LIMIT: task exceeded 30 seconds excluding idle listening"))}
        Ok(())
    }
    // Returns true only after all outstanding obligations are settled.
    fn poll(&mut self,s:&mut State)->bool{
        self.account_dispatch();
        if self.retry.is_some_and(|at|at>Instant::now()){return false}
        if self.failure.is_none() && self.cancel.load(Ordering::Acquire) {
            self.fail("cancelled","C_CANCELLED: cancelled by script_cancel");
        }
        if let Err(e)=self.check_limits(s){self.fail("failed",e.to_string())}
        if self.native.is_some(){return false}
        if self.failure.is_none() && self.phase!="recovering" {
            match self.advance(s){
                Ok(false)=>return false,
                Ok(true)=>(),
                Err(e)=>{
                    let text=e.to_string();
                    let state=if self.cancel.load(Ordering::Acquire) {"cancelled"}
                        else if text.starts_with("C_PROGRAM_STALE") || text.starts_with("C_THREAD_STALE"){"stale"}else{"failed"};
                    self.fail(state,text)
                }
            }
        }
        self.phase("cleaning");
        self.cancel.store(true,Ordering::Release);
        let cleanup=self.close(s);
        let pending=matches!(s.target.as_ref(),Some(Target::Live(t)) if t.cleanup_deadline().is_some());
        if cleanup.is_err() || pending || self.window.as_ref().is_some_and(|w|!w.idle()) {
            let issue=cleanup.err().map_or_else(||"engine cleanup pending".to_owned(),|e|e.to_string());
            if self.failure.is_none(){self.fail("failed",issue.clone())}
            self.recovery=Some(issue);
            self.phase("recovering");
            self.retry=Some(Instant::now()+Duration::from_millis(10));
            return false
        }
        self.settled_pause(s);
        self.recovery=None;
        // A live, unconfirmed call quarantines this address space. Once
        // exec or exit retires it, settle the original ID without claiming
        // a return value or ever reusing its mapping.
        if self.unknown && self.stamp == Stamp::current(s) {
            self.phase("call_unknown");
            return false
        }
        if let Err(e)=self.output.collect(&mut self.journal,true){self.fail("failed",e.to_string())}
        if let Some((state,stage,msg))=&self.failure {
            audit::c_failure(self.id,stage,msg);
            self.journal.push(json!({"kind":"diagnostic","phase":stage,"message":msg}));
            self.phase(state);
        }else{self.phase("completed")}
        self.finished=true;
        self.journal.push(json!({"kind":"end","phase":self.phase,"rc":self.rc}));
        self.record(s,self.phase);
        true
    }
}

impl State {
    pub(in crate::script::session) fn c_deadline(&self)->Option<Instant>{
        let heartbeat=*self.heartbeat.lock().unwrap()+CLIENT_GRACE;
        let mut deadline=if self.c.defer_waiters() { None } else { self.c.wait_deadline() };
        for task in self.c.tasks.values(){
            if task.phase=="call_unknown" || self.c.held() && !task.scope.held() {continue}
            let next=if task.retry.is_some(){task.retry}
                else if task.failure.is_some(){None}
                else{
                    let cap=if task.waiting_since.is_some(){heartbeat}else{task.work_until};
                    let cap=if task.role!=Some(Role::Reader){cap.min(heartbeat)}else{cap};
                    Some(task.scope.deadline().map_or(cap,|t|t.min(cap)))
                };
            deadline=deadline.into_iter().chain(next).min();
        }
        deadline
    }
    pub(in crate::script::session) fn advance_c(&mut self){
        if self.c.tasks.is_empty(){return}
        let lost=self.heartbeat.lock().unwrap().elapsed()>=CLIENT_GRACE;
        let mut order:Vec<_>=self.c.tasks.values().map(|t|(
            if t.scope.held(){0}else if t.failure.is_some(){1}else if t.role==Some(Role::Reader){3}else{2},t.id
        )).collect();
        order.sort_unstable();
        for (_,id) in order {
            let mut task=self.c.tasks.remove(&id).unwrap();
            let _call=audit::enter(task.audit.clone());
            if lost && task.role!=Some(Role::Reader){task.fail("cancelled","C_DISCONNECTED: no client heartbeat for 6 seconds")}
            let blocked = self.c.held() && matches!(task.role, None | Some(Role::Reader));
            let quarantined = task.phase=="call_unknown" && task.stamp==Stamp::current(self);
            if !blocked && !quarantined && task.poll(self) {
                self.cancel_flags.lock().unwrap().remove(&id);
                if let Some(report)=&mut task.timing{report.finish(task.phase)}
                self.record_script_outcome(id,task.phase);
                self.c.history.retain(id,task.summary(),task.journal);
            }else{self.c.tasks.insert(id,task);}
        }
    }

    pub(in crate::script::session) fn returned_c(&mut self,result:Result<CallValue>)->Result<()> {
        self.calling.store(false,Ordering::Release);
        let task=self.c.tasks.values_mut().find(|t|t.native.is_some()).ok_or("unknown native call owner")?;
        let _call=audit::enter(task.audit.clone());
        task.account_dispatch();
        let call=task.native.take().unwrap();
        task.phase("returning");
        task.scope.clear_frame();
        match result {
            Ok(CallValue::Raw(bytes)) if bytes.0.len()<=8=>{
                task.completed+=1;
                task.record_call(&call,"returned");
                let mut word=[0u8;8];
                word[..bytes.0.len()].copy_from_slice(&bytes.0);
                if let Err(e)=task.resume(u64::from_le_bytes(word)){task.fail("failed",e.to_string())}
                if task.scope.held(){task.phase("handling")}else{task.phase("running")}
            }
            Err(e) if e.is::<BeforeDispatch>()=>{
                task.record_call(&call,"not_started");
                let state=if task.cancel.load(Ordering::Acquire) {"cancelled"} else {"failed"};
                task.fail(state,format!("C_CALL_NOT_STARTED: {} on thread {}. {e}",call.name,call.tid));
            }
            other=>{
                task.record_call(&call,"unknown");
                let reason=other.err().map_or_else(||"unexpected native result".into(),|e|e.to_string());
                let message=format!("C_CALL_RESULT_UNKNOWN: {} at {:#x} on thread {}. {reason}. Do not replay side effects.",call.name,call.address,call.tid);
                task.unknown=true;
                task.failure=Some(("failed","calling",message.clone()));
                task.cancel.store(true,Ordering::Release);
                self.c.quarantined=Some(message);
                if task.plan.as_ref().is_some_and(|p|p.shared) && let Some(Target::Live(live))=&mut self.target{live.quarantine_c_storage()}
            }
        }
        Ok(())
    }
}
