use super::*;
fn backend(e: Box<dyn std::error::Error + Send + Sync>) -> g::Error {
    crate::into_model_error(e).into()
}
fn ai_command_error(name: &str) -> Option<String> {
    let breakpoint;
    let sample = match name {
        "break" | "tbreak" | "hbreak" => {
            let method = if name == "hbreak" { "hardwareBreakpoint" } else { "softwareBreakpoint" };
            breakpoint = format!(r#"const done = createCompletion();
let removed = false;
const bp = dbg.{method}("target_fn", hit => {{
    if (removed) return;
    hit.breakpoint.remove();
    removed = true;
    console.log(hit.thread.tid);
    done.complete();
}});
try {{ if (!await done.wait(1000)) console.log("timeout"); }}
finally {{ if (!removed) bp.remove(); }}"#);
            &breakpoint
        }
        "interrupt" => "console.log(await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8)));",
        "step" | "stepi" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.stepi(); console.log(t.backtrace(1)); });",
        "next" | "nexti" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.nexti(); console.log(t.backtrace(1)); });",
        "finish" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.finish(); console.log(t.backtrace(1)); });",
        "until" => r#"const dest = await dbg.getSymbol("target_fn"); if (dest) await dbg.thread(dbg.pid).withPauseThis(t => t.until(dest.address));"#,
        _ => return None,
    };
    let note = match name {
        "step" | "next" => " This example advances by one machine instruction.",
        "break" | "tbreak" | "hbreak" => " Replace target_fn with a low-frequency symbol in the running target.",
        "until" => " Replace target_fn with your destination symbol.",
        _ => "",
    };
    Some(format!("aidbg deliberately disables GDB '{name}' in AI tools. A thread left stopped while the model thinks can stall the service and trigger a watchdog restart. You must use script_run with automatic resume.{note}\n{sample}"))
}

impl GdbHost for SessionGdbAdapter<'_> {
    fn disabled_command(&self, name: &str) -> Option<String> {
        if !self.interactive && let Some(message) = ai_command_error(name) {
            return Some(message);
        }
        if self.scoped && matches!(name, "continue" | "detach" | "interrupt" | "step" | "stepi" | "next" | "nexti" | "finish" | "until") {
            return Some("GDB execution control is unavailable in pause and hit callbacks. Use the callback thread for stepping.".into());
        }
        None
    }
    fn selected_frame(&self) -> usize {
        self.shared.frame
    }
    fn selected_tid(&self) -> Option<i32> {
        self.shared
            .tid
            .or_else(|| self.target.as_ref().map(Target::pid))
    }
    fn view(&mut self) -> g::Result<&mut dyn aidbg_model::DebugTarget> {
        Ok(self.target().map_err(backend)?)
    }
    fn select(&mut self, tid: i32, frame: usize) {
        self.shared.tid = Some(tid);
        self.shared.frame = frame
    }
    fn locking(&mut self, value: Option<SchedulerLocking>) -> SchedulerLocking {
        if let Some(v) = value {
            self.shared.locking = v
        }
        self.shared.locking
    }
    fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback {
        if let Some(v) = value {
            self.shared.fallback = v
        }
        self.shared.fallback
    }
    fn unset_paths(&mut self, from: Option<&str>) -> bool {
        let count = self.shared.paths.len();
        self.shared.paths.retain(|r| from.is_some_and(|key| r.from != key));
        count != self.shared.paths.len()
    }
    fn paths(&mut self, a: &str, b: &str) {
        self.shared.path(a, b)
    }
    fn source_paths(&self) -> Vec<(String, String)> {
        self.shared
            .paths
            .iter()
            .map(|p| (p.from.clone(), p.to.clone()))
            .collect()
    }
    fn next_point_id(&mut self) -> g::Result<u32> {
        self.shared.point_id().map_err(backend)
    }
    fn removed(&mut self, ids: &[u32]) {
        self.shared.removed_points.extend(ids);
    }
    fn locked(&mut self, locked: bool) {
        self.shared.locked = locked;
    }
    fn detached(&mut self) {
        self.detached = true;
    }
    fn type_layout(&mut self, expr: &str, layout: bool) -> g::Result<String> {
        let args=self.args(expr)?;
        self.target.as_mut().ok_or_else(no_target).map_err(backend)?.expression_type(&args,self.vars,layout).map_err(backend)
    }
    fn eval_expr(&mut self,s:&str)->g::Result<aidbg_model::EvalValue>{
        Ok(self.eval_list(&[s])?.remove(0))
    }
    fn eval_list(&mut self,src:&[&str])->g::Result<Vec<aidbg_model::EvalValue>>{
        let args=self.args("")?;
        let target=self.target.as_mut().ok_or_else(no_target).map_err(backend)?;
        let rows=target.eval_many(args.tid,args.frame,self.vars,src).map_err(backend)?;
        Ok(rows.into_iter().map(|v|{
            use aidbg_model::VarValue::*;
            let int_value=match v.value{
                Pointer(a)=>Some(a.0),Unsigned(n)=>Some(n),Signed(n)=>Some(n as u64),
                Number(f) if f.fract()==0.=>Some(f as i64 as u64),Bool(b)=>Some(b as u64),_=>None
            };
            aidbg_model::EvalValue{text:v.text,int_value}
        }).collect())
    }
    fn check_binding(&self,key:&str)->g::Result<()>{
        if register(key){return Err(g::Error::Syntax(format!("register ${key} is read-only")))}
        Ok(())
    }
    fn assign(&mut self,key:&str,s:&str)->g::Result<()>{
        let args=self.args(s)?;
        self.vars.assign(self.target.as_mut().ok_or_else(no_target).map_err(backend)?,&args,key).map_err(backend)
    }
    fn emit(&mut self, s: &str) {
        // Capture before display chunking. Other scripts and action feedback
        // share the output queue, so reading the queue back would mix sources.
        if let Some(text) = self.capture.as_deref_mut() {
            if !text.is_empty() && text.len() < super::super::MAX_OUTPUT {
                text.push('\n');
            }
            let line = s.strip_suffix('\n').unwrap_or(s);
            let remaining = super::super::MAX_OUTPUT.saturating_sub(text.len());
            if line.len() > remaining {
                text.push_str(&line[..line.floor_char_boundary(remaining)]);
                text.push_str("\n* GDB return text truncated at 1 MiB.");
                self.capture = None;
            } else {
                text.push_str(line);
            }
        }
        super::super::disassembly_view::emit_chunks(s, &mut self.output);
    }
}
impl SessionGdbAdapter<'_> {
    fn target(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }
    fn args(&self,expr:&str)->g::Result<EvalArgs>{
        Ok(EvalArgs{tid:self.tid()?,expr:expr.into(),frame:self.shared.frame.try_into().map_err(|_|g::Error::Syntax("invalid frame".into()))?})
    }
}
