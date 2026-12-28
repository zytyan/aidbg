//! Single ptrace owner. No RPC waits, compiler jobs or client heartbeats
//! occupy this thread. The poll timeout is the earliest local deadline.
use super::*;
use aidbg_model::{VAddr,session::StopEvent};

pub(super) fn run(
    _state_dir:PathBuf, session_id:String, commands:CommandReceiver,
    cancelled:Arc<AtomicBool>,wake:Arc<Wake>,heartbeat:Arc<Mutex<Instant>>,calling:Arc<AtomicBool>,
)->Result<()>{
    let mut poll=SessionPoll::default();
    let mut state=State{
        cancel_flags:commands.1.clone(),
        c:Default::default(),calling,heartbeat,gdb_call:None,type_revision:0,c_types:Default::default(),
        shared:Default::default(),gdb:Default::default(),session_id,wake:wake.clone(),
        target:None,released_output:VecDeque::new(),follow_fork:false,generation:0,lookup_generation:0,
        cancelled:cancelled.clone(),output:VecDeque::new(),output_size:0,output_dropped:false,
        script_outcomes:BTreeMap::new(),target_error:None,events:Default::default(),
        reported_signals:VecDeque::new(),dropped_signals:0,
    };
    let mut opening=None::<core_open::Opening>;
    let mut deferred_summaries=VecDeque::new();
    loop {
        wake.clear()?;
        let closing=cancelled.load(Ordering::Acquire);
        if closing {state.c.cancel_all("C_CANCELLED: session ending")}
        if let Err(e)=state.tick(&mut deferred_summaries){
            let reason=e.to_string();
            state.c.fault(&reason);
            state.target_error=Some(reason);
        }
        // Process cancellation before the next effectful VM step.
        let mut message=if closing {None}else{commands.pop(opening.is_some())};
        if message.as_ref().is_some_and(|m|matches!(m.command,Command::ScriptCancel(_))) {
            state.command(message.take().unwrap(),&mut opening);
            wake.notify();
        }
        state.advance_c();
        if !state.c.defer_waiters(){state.notify_waiters()}
        if !closing && !deferred_summaries.is_empty() && !state.c.held(){
            for row in deferred_summaries.drain(..){state.signal_summary(&row)}
        }
        if closing && !state.calling.load(Ordering::Acquire) && state.c.shutdown_ready(){
            state.replace(None);
            return Ok(())
        }
        if let Some(message)=message{
            if !message.reply.is_closed(){state.command(message,&mut opening)}
            continue
        }
        if let Some(result)=opening.as_mut().and_then(core_open::Opening::poll){
            if let Some(msg)=opening.take().unwrap().commit(result,&mut state){state.command(msg,&mut opening)}
            continue
        }
        state.wait_for_activity(&mut poll,state.c_deadline())?;
    }
}

impl State {
    fn decide_signal(&mut self, req: SignalRequest) -> Result<Value> {
        use signal_request::Action;
        use target::SignalDecision;
        self.require_idle_call()?;
        let decision = match req.action() {
            Action::DeliverResume => SignalDecision::DeliverAndResume,
            Action::DiscardResume => SignalDecision::DiscardAndResume,
            Action::Discard => SignalDecision::DiscardAndStayPaused,
            Action::Unspecified => return Err(error("Choose a signal action.")),
        };
        let Some(Target::Live(live)) = &mut self.target else { return Err(no_target()) };
        if live.pending_signal_snapshot(req.tid).map(|s| s.0) != Some(req.sequence) {
            return Err(error("Signal stop expired. Refresh status before deciding."));
        }
        live.decide_signal(req.tid, Some(req.sequence), decision)?;
        Ok(json!({"tid":req.tid, "sequence":req.sequence, "status":"completed"}))
    }
    fn command(&mut self,message:Message,opening:&mut Option<core_open::Opening>){
        let Message{command,call,cancel,reply}=message;
        let _call=crate::audit::enter(call.clone());
        let (operation,script)=match &command{
            Command::Run(_)=>("run",None),Command::Attach(..)=>("attach",None),Command::Core(_)=>("core_open",None),
            Command::Snapshot(_)=>("snapshot",None),Command::SnapshotSymbols(_)=>("snapshot_symbols",None),
            Command::DecideSignal(_)=>("decide_signal",None),
            Command::Gdb(_)=>("gdb",None),Command::Status=>("status",None),Command::Shell(_)=>("shell",None),
            Command::CRun(..)=>("c_run",None),Command::ScriptWait(w)=>("script_wait",Some(w.script_id)),
            Command::ScriptCancel(id)=>("script_cancel",Some(*id)),Command::CClear=>("c_clear",None),
            Command::Result(_)=>("result",None),
        };
        crate::audit::record(||crate::audit::Event::Command{name:operation,script});
        let mut timing=crate::snapshot_timing::begin(operation,script);
        if matches!(&command,Command::Core(_)|Command::Run(_)|Command::Attach(..)|Command::Snapshot(_)|Command::SnapshotSymbols(_))
            && let Err(e)=self.require_idle_call(){return self.send_reply(reply,Err(e))}
        let result=match command {
            Command::Status=>{
                let mut text=self.status();
                if opening.is_some(){text.push_str("\nOpening core")}
                let mut response=self.tool_reply(Ok(Value::from(text)),false);
                response.c_tasks_json=self.c.summaries().to_string().into_bytes();
                if let Some(Target::Core(core))=&self.target{response.elf_summary_json=serde_json::to_vec(&core.elf_summary).unwrap()}
                let _=reply.send(response);
                return
            }
            Command::Core(args)=>{
                match core_open::start(args,cancel.clone(),self.cancelled.clone(),self.wake.clone()){
                    Ok(job)=>*opening=Some(core_open::Opening::new(call,job,reply,cancel,self.generation)),
                    Err(e)=>self.send_reply(reply,Err(e)),
                }
                return
            }
            Command::CRun(req,observer)=>return self.submit_c(req,observer,reply,timing.as_mut()),
            Command::ScriptWait(w)=>return self.observe(w.script_id,w.after.map_or(c::Until::Done,c::Until::Next),w.result_wait_ms,reply),
            Command::ScriptCancel(id)=>{
                self.c.cancel(id,"C_CANCELLED: cancelled by script_cancel");
                self.advance_c();
                return self.observe(id,c::Until::Cancel,0,reply)
            }
            Command::CClear=>self.clear_c(),
            Command::DecideSignal(req)=>self.decide_signal(req),
            Command::Gdb(req)=>return self.gdb_command(req,reply),
            Command::Run(req)=>self.launch(req),
            Command::Attach(pid,scratchpad)=>self.attach(pid,scratchpad),
            Command::SnapshotSymbols(id)=>self.target_mut().and_then(|t|t.snapshot_symbols(&id)).and_then(|r|Ok(serde_json::to_value(r)?)),
            Command::Snapshot(req)=>self.target_mut().and_then(|t|t.snapshot(req.into())).and_then(|r|Ok(serde_json::to_value(r)?)),
            Command::Shell(result)|Command::Result(result)=>result,
        };
        self.send_reply(reply,result);
    }

    fn attach(&mut self,pid:i32,scratchpad:Option<bool>)->Result<Value>{
        let session=self;
                        let (current, scratchpad, released) = if let Some(Target::Live(live)) = &mut session.target
                            && live.pid == pid && live.verify().is_ok()
                        {
                            // Reattaching never releases an existing exec, signal or manual stop.
                            if let Some(enabled) = scratchpad { live.auto_scratch = enabled; }
                            let status = state::ScratchpadStatus::prepare(live, false);
                            (live.execution_state(), status, Vec::new())
                        } else {
                            let mut live = crate::snapshot_timing::measure("attach", || Live::attach(pid))?;
                            live.auto_scratch = scratchpad.unwrap_or(true);
                            let status = state::ScratchpadStatus::prepare(&mut live, false);
                            live.resume_initial()?;
                            (live.execution_state(), status, session.replace(Some(Target::Live(live))))
                        };
                        Ok(serde_json::to_value(AttachStatus {pid, state: current, attached: true, released, scratchpad})?)
    }

    fn event(&mut self,row:StopEvent) {
        let tid=row.tid;
        let sequence=self.events.push(row);
        if let Some(tid)=tid && let Some(Target::Live(live))=&mut self.target{live.track_stop(tid,sequence)}
    }

    fn signal_summary(&mut self,row:&StopEvent){
        let (Some(Target::Live(live)),Some(tid),Some(seq))=(&self.target,row.tid,row.sequence) else{return};
        if live.holds_stop(tid,seq) && let Some(text)=live.stop_summary(tid,row) {
            Self::push_output(&mut self.output,&mut self.output_size,&mut self.output_dropped,
                QueuedOutput::encoded(SessionOutput{control:true,
                    json:json!({"kind":"stop_summary","text":text,"sequence":seq,"tid":tid}).to_string().into_bytes()}));
        }
    }

    fn tick(&mut self,deferred_summaries:&mut VecDeque<StopEvent>)->Result<()>{
        let Some(Target::Live(live))=&mut self.target else{return Ok(())};
        live.drain_io()?;
        let result=live.tick();
        live.charge_c_stops(|elapsed|self.c.charge_internal(elapsed));
        let mut events=result?;
        if events.iter().any(|e|matches!(e,Event::Exit{process:true,..})){live.drain_io()?}
        events.sort_by_key(|e|match e{
            Event::Breakpoint{tid,..}|Event::CReturn{tid,..}|Event::Syscall{tid,..}|Event::Signal{tid,..}=>live.c_stop(*tid).map_or(u64::MAX,|s|s.sequence),
            _=>0,
        });
        if let Some(result)=live.call_result.take(){
            if let Some(call)=self.gdb_call.take(){self.finish_gdb_call(call,result)}
            else{self.returned_c(result)?}
        }
        let mut release=BTreeSet::new();
        for event in events {
            match event {
                Event::Fork{parent,tid,..}=>{
                    self.invalidate_address_space();
                    self.events.reset();
                    self.event(StopEvent{kind:"fork".into(),reason:Some("fork".into()),tid:Some(tid),
                        paused:Some(true),parent_pid:Some(parent),..Default::default()});
                }
                Event::Exec{tid,executable}=>{
                    self.invalidate_address_space();
                    self.event(StopEvent{kind:"exec".into(),reason:Some("exec".into()),tid:Some(tid),
                        paused:Some(true),executable:executable.map(|p|p.to_string_lossy().into_owned()),..Default::default()});
                }
                Event::Breakpoint{tid,id,address,watch}=>{
                    let live=self.target_mut()?.live()?;
                    let stop=live.c_stop(tid).ok_or("breakpoint stop disappeared")?;
                    let Some((owner,hits))=live.point_hit(tid,id)? else{release.insert(tid);continue};
                    if self.claim_c_hit(owner,stop,c::Cause::Point(address,watch.as_ref())){continue}
                    let mut row=StopEvent{
                        kind:if watch.is_some(){"watchpoint"}else{"breakpoint"}.into(),
                        reason:Some("breakpoint".into()),hit_count:Some(hits),tid:Some(tid),breakpoint_id:Some(owner),
                        address:Some(VAddr(address)),paused:Some(true),..Default::default()
                    };
                    if let Some(w)=watch{
                        row.length=Some(w.length as u32);row.before=w.before.map(VAddr);
                        row.after=w.after.map(VAddr);row.access=w.access.map(String::from)
                    }
                    self.event(row);
                    release.insert(tid);
                }
                Event::CReturn{tid,owner,entry,address}=>{
                    if let Some(stop)=self.target_mut()?.live()?.c_stop(tid)
                        && self.claim_c_hit(owner,stop,c::Cause::Return{entry,address}){continue}
                    release.insert(tid);
                }
                Event::Syscall{tid,row}=>{
                    if let Some(owner)=row.catch_id.and_then(|id|u32::try_from(id).ok())
                        && let Some(stop)=self.target_mut()?.live()?.c_stop(tid)
                        && self.claim_c_hit(owner,stop,c::Cause::Syscall(&row)){continue}
                    self.event(*row);
                    release.insert(tid);
                }
                Event::Signal{tid,number,fault}=>{
                    let live=self.target_mut()?.live()?;
                    let held=live.paused(tid);
                    let claimed=if let Some(owner)=live.c_signal_owner(tid,number) && let Some(stop)=live.c_stop(tid){
                        let sample=live.c_signal(tid,number,fault);
                        self.claim_c_hit(owner,stop,c::Cause::Signal(sample))
                    }else{false};
                    if !held {
                        if !claimed && let Some(stop)=self.target_mut()?.live()?.c_stop(tid){self.target_mut()?.live()?.finish_c_hit(stop)?;}
                        continue
                    }
                    let name=nix::sys::signal::Signal::try_from(number).map_or_else(|_|format!("SIG{number}"),|s|s.to_string());
                    let mut row=StopEvent{kind:"signal".into(),reason:Some("signal".into()),tid:Some(tid),
                        signal_number:Some(number),signal_name:Some(name),fault_address:fault.map(VAddr),
                        paused:Some(true),..Default::default()};
                    let seq=self.events.push(row.clone());
                    row.sequence=Some(seq);
                    let live=self.target_mut()?.live()?;
                    live.track_stop(tid,seq);
                    // A retained signal already has its own hold. Cold DWARF
                    // lookups for its debugger display can outlast a C hit.
                    // Record the stop now and only format it after C cleanup.
                    if self.c.held(){
                        if deferred_summaries.len()>=events::QUEUE_LIMIT {
                            deferred_summaries.pop_front();
                            self.output_dropped=true;
                        }
                        deferred_summaries.push_back(row.clone());
                    }else{self.signal_summary(&row)}
                    if self.reported_signals.len()>=events::QUEUE_LIMIT{self.reported_signals.pop_front();self.dropped_signals+=1}
                    self.reported_signals.push_back(row);
                    if !claimed{self.c.fault("C_SIGNAL: target signal retained. Inspect status before continuing.");}
                }
                Event::Exit{tid,process,result}=>{
                    if process{self.invalidate_address_space()}else{self.shared.thread_exit(tid);self.c.retired(tid)}
                    let mut row=StopEvent{kind:"exit".into(),stop_reason:Some("exit".into()),tid:Some(tid),
                        scope:Some(if process{"process"}else{"thread"}.into()),..Default::default()};
                    match result{
                        Some(crate::trace::LaunchExit::Code(n))=>{row.reason=Some("code".into());row.code=Some(n)}
                        Some(crate::trace::LaunchExit::Signal(n))=>{row.reason=Some("signal".into());row.signal=Some(n)}
                        None=>row.reason=Some("unknown".into()),
                    }
                    self.events.push(row);
                }
            }
        }
        for tid in release{self.target_mut()?.live()?.finish_event(tid)?}
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct AttachStatus<'a> {
    pid: i32,
    state: &'a str,
    attached: bool,
    released: Vec<i32>,
    #[serde(flatten)]
    scratchpad: state::ScratchpadStatus,
}
