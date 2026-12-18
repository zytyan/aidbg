use super::*;

#[derive(Default)]
pub(super) struct Feedback {
    scripts:BTreeMap<u64,ScriptFeedback>,
    seen:BTreeSet<(Arc<str>,u64,&'static str)>,
    order:VecDeque<(Arc<str>,u64,&'static str)>,
}
struct ScriptFeedback {
    file:Arc<str>,
    bigint_reported:bool,
}
impl Feedback {
    pub fn start(&mut self,id:u64,file:Option<String>) {
        if self.scripts.len()>=512 { self.scripts.pop_first(); }
        let key=file.filter(|s|s.len()<=4096).unwrap_or_else(||format!("script-{id}.ts"));
        self.scripts.insert(id,ScriptFeedback{file:key.into(),bigint_reported:false});
    }
}
#[derive(serde::Deserialize)]
pub(super) struct Action {
    name:String, tid:Option<i32>, probe:Option<u64>, detail:Option<String>, stack:String,
}
impl State {
    pub(super) fn action(&mut self,a:Action)->Result<()> {
        let Some((script,line))=source_map::site(&a.stack,&self.source_maps) else {return Ok(())};
        let Some(feedback)=self.feedback.scripts.get_mut(&script) else {return Ok(())};
        let (key,message)=match a.name.as_str() {
            "jsonBigInt"=>{
                if feedback.bigint_reported {return Ok(())}
                feedback.bigint_reported=true;
                ("jsonBigInt","JSON.stringify formatted bigint values as decimal strings.")
            },
            "sample"=>("sample","Temporary probe installed. traceHits removes it when sampling ends."),
            "call"=>("call","Target function returned. Its side effects persist after the callback."),
            "syscall"=>("syscall","System call executed in the target. Check the return value."),
            "once"=>("once","One-shot probe installed. Removed before the first callback. Use point.remove() in finally to cancel if no hit arrives."),
            "probe"=>("probe","Probe installed. It remains active after script completion until removed. Use point.remove() in finally."),
            "pending"=>("pending","Pending probe registered. It can bind when a module loads. Use point.remove() to cancel."),
            "removed"=>("removed","Probe removed."),
            "disabled"=>("disabled","Probe disabled. The handle can enable it again."),
            "enabled"=>("enabled","Probe enabled."),
            "pauseAll"=>("pauseAll","All threads acquired for this callback. Return promptly to release temporary stops."),
            "pauseSome"=>("pauseSome","Selected threads acquired for this callback. Return promptly to release temporary stops."),
            "evalRunning"=>("evalRunning","Warning: thread.eval() on a running thread can pause it for each call. Group related reads in one short withPauseThis callback."),
            "write"=>("write","Target memory written. Changes persist after the callback."),
            "registers"=>("registers","Registers written. Resuming uses the new values."),
            "allocate"=>("allocate","Target memory allocated. Free it when no longer needed."),
            "free"=>("free","Target mapping released. Do not reuse its addresses."),
            "protect"=>("protect","Target mapping permissions changed."),
            "symbols"=>("symbols","Requested symbol resolution while paused. Slow lookups can trigger a watchdog. Omit dangerResolveSymbolsWhilePaused to release temporary stops first."),
            "holdAsk"=>("holdAsk","Thread held while waiting for input. Reply or reject, then leave the callback to release it."),
            "signalOn"=>("signalOn","Signal callback registered. Set a decision before returning or the signal remains pending."),
            "signalOff"=>("signalOff","Signal override removed. Default policy applies to future signals."),
            "syscallOn"=>("syscallOn","Syscall tracing enabled. Frequent stops can slow the service. Pass null as the phase to stop tracing."),
            "syscallOff"=>("syscallOff","Syscall tracing disabled for this selection."),
            "discardSignal"=>("discardSignal","Signal discarded. This callback still controls the thread. An unchanged fault may recur."),
            "deliverSignalAndStep"=>("deliverSignalAndStep","Signal delivered for stepping. The target may exit."),
            "decision"=>("decision","Signal decision recorded. It takes effect at callback end."),
            "deliverAndResume"=>("deliverAndResume","Signal delivered. The target may exit."),
            "discardAndStayPaused"=>("discardAndStayPaused","Signal discarded. Thread remains paused. Use continue when ready."),
            "discardAndResume"=>("discardAndResume","Signal discarded and resume requested. An unchanged fault may recur."),
            "scratchpad"=>("scratchpad","Target scratchpad ready."),
            _=>return Ok(()),
        };
        let Action{tid,probe,detail,..}=a;
        crate::audit::record(||crate::audit::Event::Action{script,line,action:key,tid,probe,detail:detail.clone()});
        // Limit memory and output even for generated scripts with thousands of distinct lines.
        if key!="jsonBigInt" {
            let file=feedback.file.clone();
            if !self.feedback.seen.insert((file.clone(),line,key)) {return Ok(())}
            self.feedback.order.push_back((file,line,key));
            if self.feedback.order.len()>4096 && let Some(old)=self.feedback.order.pop_front() {
                self.feedback.seen.remove(&old);
            }
        }
        let mut text=format!("script-{script}.ts:{line}");
        if let Some(tid)=tid {text.push_str(&format!(" TID {tid}"));}
        if let Some(id)=probe {text.push_str(&format!(" probe #{id}"));}
        if let Some(d)=&detail {text.push_str(&format!(" ({d})"));}
        text.push(' ');
        text.push_str(message);
        self.log(script,serde_json::json!({"kind":"action","action":key,"text":text,"line":line,"tid":tid,"probe":probe,"detail":detail}));
        Ok(())
    }
}
