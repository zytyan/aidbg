use super::*;
use aidbg_expr::{Prepared, bytecode::LoopBudget};
fn backend(e: Box<dyn std::error::Error + Send + Sync>) -> g::Error {
    crate::into_model_error(e).into()
}
fn ai_command_error(name: &str) -> Option<String> {
    let breakpoint;
    let sample = match name {
        "break" | "tbreak" | "hbreak" => {
            let method = if name == "hbreak" { "hardwareBreakpoint" } else { "softwareBreakpoint" };
            breakpoint = format!(r#"const bp = dbg.{method}Once("target_fn", hit => console.log(hit.thread.tid));
if (!await bp.waitHit(1000)) console.log("timeout");"#);
            &breakpoint
        }
        "interrupt" => "console.log(await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8)));",
        "step" => "await dbg.thread(dbg.pid).withPauseThis(t => t.step());",
        "stepi" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.stepi(); console.log(await t.backtrace(1)); });",
        "next" => "await dbg.thread(dbg.pid).withPauseThis(t => t.next());",
        "nexti" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.nexti(); console.log(await t.backtrace(1)); });",
        "finish" => "await dbg.thread(dbg.pid).withPauseThis(async t => { await t.finish(); console.log(await t.backtrace(1)); });",
        "until" => "await dbg.thread(dbg.pid).withPauseThis(t => t.until());",
        _ => return None,
    };
    let note = match name {
        "stepi" | "nexti" | "finish" => r#" Inside a controlled callback you can also use await t.fmt.gdb("ni; x/i $pc") on its thread."#,
        "step" | "next" => " Inside a controlled callback use await t.fmt.gdb(\"next\") for a source line.",
        "break" | "tbreak" | "hbreak" => " Replace target_fn with a low-frequency symbol. For repeated hits use dbg.hardwareBreakpoint and complete after the desired hit. For one hit use this example.",
        "until" => " Use t.until(42) for a line or t.runToAddress(pc) for an unrestricted address.",
        _ => "",
    };
    Some(format!("aidbg AI tools reject GDB '{name}' here. A thread left stopped while the model thinks can stall the service and trigger a watchdog restart. You must use script_run with automatic resume.{note}\n{sample}"))
}

impl GdbHost for SessionGdbAdapter<'_> {
    fn cache_expressions(&mut self, enabled: bool) {
        self.vars.cache_expressions(enabled);
    }
    fn read_batch(&mut self, enabled: bool) -> g::Result<()> {
        let tid = if enabled { self.selected_tid() } else { None };
        if let Some(Target::Live(live)) = self.target {
            live.read_batch(tid).map_err(backend)?;
        }
        Ok(())
    }
    fn script_steps(&self) -> bool { self.scope.is_some() }
    fn script_tid(&self) -> Option<i32> { self.pinned.or(self.scope.as_ref()?.selected) }
    fn can_bind_thread(&self, tid:i32) -> bool {
        self.pinned.is_none_or(|p|p == tid) && self.scope.as_ref().is_some_and(|s|s.members.contains_key(&tid))
    }
    fn bind_thread(&mut self, tid:i32) {
        if self.pinned.is_none() && let Some(scope) = &mut self.scope { scope.selected = Some(tid); }
    }
    fn disabled_command(&self, name: &str) -> Option<String> {
        if let Some(scope) = &self.scope && matches!(name, "step" | "next" | "until" | "stepi" | "nexti" | "finish") {
            return scope.signal_pending.then(||"Pending signal. Use hit.discardSignal() or await hit.deliverSignalAndStep() before stepping. A callback-end decision is deferred.".into());
        }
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
    fn swap_selection(&mut self, selection: (Option<i32>,usize)) -> (Option<i32>,usize) {
        let saved = (self.shared.tid,self.shared.frame);
        (self.shared.tid,self.shared.frame) = selection;
        saved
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
    fn detached(&mut self) {
        self.detached = true;
    }
    fn type_layout(&mut self, expr: &str, layout: bool) -> g::Result<String> {
        let args=self.args(expr)?;
        self.target.as_mut().ok_or_else(no_target).map_err(backend)?.expression_type(&args,self.vars,layout).map_err(backend)
    }
    fn eval_expr(&mut self,s:&str)->g::Result<aidbg_model::EvalValue>{
        self.eval_prepared(&Prepared::read(s).map_err(g::Error::Syntax)?)
    }
    fn eval_list(&mut self,src:&[Prepared<'_>])->g::Result<Vec<aidbg_model::EvalValue>>{
        let args=self.args("")?;
        let target=self.target.as_mut().ok_or_else(no_target).map_err(backend)?;
        let rows=target.eval_many(args.tid,args.frame,self.vars,src).map_err(backend)?;
        Ok(rows.into_iter().map(evaluated).collect())
    }
    fn condition(&mut self, expr: &Prepared<'_>, budget: LoopBudget) -> g::Result<bool> {
        let args = self.args("")?;
        self.target.as_mut().ok_or_else(no_target).map_err(backend)?
            .eval_condition(args.tid, args.frame, self.vars, expr, budget).map_err(backend)
    }
    fn print_fields(&mut self, fields:&[&Prepared<'_>]) -> g::Result<Option<Vec<String>>> {
        let args = self.args("")?;
        let target = self.target.as_mut().ok_or_else(no_target).map_err(backend)?;
        self.vars.print_fields(target,&args,fields).map_err(backend)
    }
    fn print_value(&mut self, expr: &Prepared<'_>)->g::Result<aidbg_model::EvalValue>{
        let args = self.args("")?;
        let target = self.target.as_mut().ok_or_else(no_target).map_err(backend)?;
        self.vars.print_value(target,&args,expr).map(evaluated).map_err(backend)
    }
    fn history(&mut self, center:Option<usize>)->g::Result<String>{
        self.vars.history(self.target.as_ref().ok_or_else(no_target).map_err(backend)?, center).map_err(backend)
    }
    fn automatic(&mut self, key:&str, value:u64, width:usize) { self.vars.automatic(key,value,width); }
    fn proc_info(&mut self, what:g::ProcQuery) -> g::Result<String> {
        use g::ProcQuery::*;
        use std::{fs,io::Read};
        if matches!(what,LaunchArgs) {
            return Ok(match &self.shared.launch_args {
                Some(args) => format!("Argument list to give program being debugged when it is started is {args:?}."),
                None => "No launch arguments recorded. For an attached process use info proc cmdline.".into(),
            });
        }
        let Target::Live(live) = self.target().map_err(backend)? else {
            return Err(g::Error::Backend("Live process information unavailable for a core file".into()));
        };
        // Never follow a PID supplied in command text or one found in a core.
        live.verify().map_err(backend)?;
        let read = |name:&str| -> crate::Result<String> {
            let mut buf = Vec::new();
            fs::File::open(live.root.join(name))?.take(65537).read_to_end(&mut buf)?;
            let mut text = String::from_utf8_lossy(&buf[..buf.len().min(65536)]).into_owned();
            if buf.len()>65536 { text.push_str(" [truncated]"); }
            Ok(text)
        };
        let link = |name:&str| -> crate::Result<String> {
            Ok(fs::read_link(live.root.join(name))?.to_string_lossy().into_owned())
        };
        let text = (|| -> crate::Result<String> {
            let mut rows = vec![format!("process {}",live.pid)];
            if matches!(what, Summary | Cmdline) {
                let args = read("cmdline")?;
                rows.push(format!("cmdline = '{}'", args.trim_end_matches('\0').replace('\0'," ")));
            }
            if matches!(what, Summary | Cwd) { rows.push(format!("cwd = '{}'",link("cwd")?)); }
            if matches!(what, Summary | Exe) { rows.push(format!("exe = '{}'",link("exe")?)); }
            if matches!(what, Status) { rows.push(read("status")?); }
            if matches!(what, Stat) { rows.push(read("stat")?); }
            if matches!(what, Files) {
                let mut fds = fs::read_dir(live.root.join("fd"))?.take(257)
                    .filter_map(|item|item.ok()?.file_name().to_str()?.parse::<u32>().ok()).collect::<Vec<_>>();
                fds.sort_unstable();
                rows.push("FD  File".into());
                for fd in fds.iter().take(256) {
                    if let Ok(path) = link(&format!("fd/{fd}")) { rows.push(format!("{fd}  {path}")); }
                }
                if fds.len()>256 { rows.push("File list truncated at 256 descriptors.".into()); }
            }
            Ok(rows.join("\n"))
        })().map_err(backend)?;
        live.verify().map_err(backend)?;
        Ok(text)
    }
    fn binding_names(&self) -> Vec<String> { self.vars.names().map(str::to_owned).collect() }
    fn check_binding(&self,key:&str)->g::Result<()>{
        if register(key){return Err(g::Error::Syntax(format!("register ${key} is read-only")))}
        Ok(())
    }
    fn assign(&mut self,key:&str,s:&Prepared<'_>,budget:LoopBudget)->g::Result<()>{
        let args=self.args("")?;
        self.vars.assign(self.target.as_mut().ok_or_else(no_target).map_err(backend)?,&args,key,s,budget).map_err(backend)
    }
    fn fragment(&mut self, s: &str) {
        // printf, output and echo do not imply a newline.
        self.partial.push_str(s);
        if self.partial.ends_with('\n') || self.partial.len() >= super::super::MAX_OUTPUT {
            self.flush_fragment();
        }
    }
    fn emit(&mut self, s: &str) {
        if self.partial.is_empty() {
            self.line(s);
        } else {
            self.partial.push_str(s);
            self.flush_fragment();
        }
    }
}
impl SessionGdbAdapter<'_> {
    pub(super) fn flush_fragment(&mut self) {
        if !self.partial.is_empty() {
            let line = std::mem::take(&mut self.partial);
            self.line(&line);
        }
    }
    fn line(&mut self, s: &str) {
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

fn evaluated(v: Evaluation) -> aidbg_model::EvalValue {
    use aidbg_model::VarValue::*;
    let int_value=match v.value{
        Pointer(a)=>Some(a.0),Unsigned(n)=>Some(n),Signed(n)=>Some(n as u64),
        Number(f) if f.fract()==0.=>Some(f as i64 as u64),Bool(b)=>Some(b as u64),_=>None
    };
    aidbg_model::EvalValue{text:v.text,int_value}
}
