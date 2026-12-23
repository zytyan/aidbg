use super::target::api::*;
use super::target::expression::{Bindings,register};
use super::{State, Target, no_target, host::{GdbArgs,Batch}};
use crate::{Result, error};
use aidbg_gdb::{self as g, GdbHost, NextFallback};

use serde_json::Value;

#[derive(Default)]
pub(super) struct SharedDebugState {
    tid: Option<i32>,
    frame: usize,
    bindings: Bindings,
    pub(super) launch_args: Option<String>,
    fallback: NextFallback,
    pub(super) paths: Vec<SourcePath>,
    next_point: u32,
    pub(super) removed_points: Vec<u32>,
}
impl SharedDebugState {
    pub(super) fn reset(&mut self) {
        *self = Self {
            next_point: self.next_point,
            ..Self::default()
        };
    }
    pub(super) fn thread_exit(&mut self, tid: i32) {
        if self.tid == Some(tid) {
            self.tid = None;
            self.frame = 0;
        }
    }

    pub(super) fn selection(&self) -> Selection {
        Selection {
            tid: self.tid,
            index: self.frame as u32,
            fallback: self.fallback.name(),
        }
    }
    pub(super) fn path(&mut self, from: &str, to: &str) {
        if let Some(row) = self.paths.iter_mut().find(|r| r.from == from) {
            row.to = to.into()
        } else {
            self.paths.push(SourcePath {
                from: from.into(),
                to: to.into(),
            })
        }
    }
    pub(super) fn point_id(&mut self) -> Result<u32> {
        self.next_point = self
            .next_point
            .checked_add(1)
            .ok_or_else(|| error("breakpoint IDs exhausted"))?;
        Ok(self.next_point)
    }
}
struct SessionGdbAdapter<'a> {
    target: &'a mut Option<Target>,
    vars: &'a mut Bindings,
    shared: &'a mut SharedDebugState,
    output: &'a mut dyn FnMut(Value),
    capture: Option<&'a mut String>,
    partial: String,
    detached: bool,
    scoped: bool,
    interactive: bool,
    scope: Option<&'a mut super::async_context::Scope>,
    pinned: Option<i32>,
}
#[derive(serde::Deserialize)]
pub(super) struct ResumeBatch {
    abort: bool,
    tid: Option<i32>,
}

// Exists only while a script has yielded to a controlled thread operation.
// The continuation lives in the stop's grant, so timeout and detach drop it.
pub(super) struct PendingBatch {
    id: u64,
    command: String,
    pinned: Option<i32>,
    plan: Option<g::ScriptPlan>,
    explicit: Option<Bindings>,
    text: Option<String>,
}

impl State {
    pub(super) fn context_selection(&mut self, key: u64) -> Result<Selection> {
        let mut selection = self.shared.selection();
        if key != 0 && let Some(tid) = self.check_context(key, None)? {
            selection.tid = Some(tid);
            selection.index = self.contexts.get(key)?.frames.get(&tid).copied().unwrap_or(0) as u32;
        }
        Ok(selection)
    }

    pub(super) fn execute_gdb(&mut self, command:String, interactive:bool) -> Result<Value> {
        let mut batch = PendingBatch { id:0, command, pinned:None, plan:None, explicit:None, text:None };
        self.execute_batch(&mut batch,0,interactive)?;
        Ok(serde_json::to_value(Status {status:"completed"}).expect("serializable Status"))
    }

    pub(super) fn host_gdb(&mut self, key:u64, args:GdbArgs) -> Result<Batch> {
        if args.generation != self.generation { return Err(error("debugger target changed")); }
        let explicit = if !args.explicit { None }
            else if args.locals.is_empty() { Some(Bindings::default()) }
            else { Some(Bindings::imports(self.target_mut()?,args.locals)?) };
        if key == 0 && args.tid.is_some() { return Err(error("No active callback for this thread")); }
        if let Some(expr) = aidbg_expr::standalone_call(&args.command) {
            self.check_call()?;
            let (tid, frame) = if key != 0 {
                let tid = self.check_context(key, args.tid)?.ok_or("select a callback thread before call")?;
                let scope = self.contexts.get(key)?;
                if scope.pending.contains_key(&args.tid) { return Err(error("await the pending GDB step first")); }
                (tid, scope.frames.get(&tid).copied().unwrap_or(0) as u32)
            } else {
                let Some(Target::Live(live)) = &self.target else { return Err(error("call requires a live target")); };
                let tid = match (self.shared.tid, live.tids().as_slice()) {
                    (Some(tid), _) => tid,
                    (None, [tid]) => *tid,
                    _ => return Err(error("select a thread with thread TID before call")),
                };
                (tid, self.shared.frame as u32)
            };
            let vars = explicit.as_ref().unwrap_or(&self.shared.bindings);
            let outcome = self.target.as_mut().ok_or_else(no_target)?
                .eval_bound(&EvalArgs { tid, frame, expr:expr.into() }, vars, true)?;
            if !outcome.called { return Err(error("expected call function(args)")); }
            self.suspend_call(tid);
            return Ok(Batch {called:Some(tid),text:String::new(),changes:vec![],error:None,step:None});
        }
        let id = args.stack.as_deref().and_then(|stack| super::source_map::site(stack,&self.source_maps))
            .map_or(args.id, |(script,_)| script);
        let batch = PendingBatch { id, command:args.command, pinned:args.tid, plan:None, explicit, text:Some(String::new()) };
        self.script_batch(key,batch,false)
    }

    pub(super) fn resume_gdb(&mut self, key:u64, ResumeBatch {abort,tid}:ResumeBatch) -> Result<Batch> {
        let batch=self.contexts.get(key)?.pending.remove(&tid).ok_or_else(||error("No pending GDB step"))?;
        self.script_batch(key,batch,abort)
    }

    fn script_batch(&mut self, key:u64, mut batch:PendingBatch, abort:bool) -> Result<Batch> {
        if key != 0 {
            self.check_context(key,batch.pinned)?;
            if self.contexts.get(key)?.pending.contains_key(&batch.pinned) {
                return Err(error("This callback already has a pending GDB step. Await it first."));
            }
        }
        let result=if abort {Ok(None)} else { self.execute_batch(&mut batch,key,false) };
        if let Ok(Some(request)) = result {
            self.contexts.get(key)?.pending.insert(batch.pinned,batch);
            return Ok(Batch {called:None,text:String::new(),changes:vec![],error:None,step:Some((request.method,request.count,request.locations))});
        }
        let changes=batch.explicit.map(|b|b.exports()).unwrap_or_default();
        let issue=match result {
            Err(e) if changes.is_empty() => return Err(e),
            Err(e) => Some(e.to_string()),
            _ => None,
        };
        Ok(Batch {called:None,text:batch.text.unwrap_or_default(),changes,error:issue,step:None})
    }

    fn execute_batch(&mut self, batch:&mut PendingBatch, key:u64,
                     interactive:bool) -> Result<Option<g::ScriptStep>> {
        let id=batch.id;
        let scoped = self.in_pause();
        let scope = if key == 0 { None } else { Some(self.contexts.get(key)?) };
        let saved = (self.shared.tid, self.shared.frame);
        if let Some(tid) = batch.pinned.or_else(||scope.as_ref()?.selected) {
            self.shared.tid = Some(tid);
            self.shared.frame = scope.as_ref().and_then(|s| s.frames.get(&tid)).copied().unwrap_or(0);
        }
        // Explicit JS records are isolated, including an empty record. Only
        // the CLI, MCP and fmt.gdb without a record share target-local state.
        let mut saved_bindings = std::mem::take(&mut self.shared.bindings);
        let vars = batch.explicit.as_mut().unwrap_or(&mut saved_bindings);
        let mut adapter = SessionGdbAdapter {
            scoped,
            interactive,
            target: &mut self.target,
            shared: &mut self.shared,
            capture:batch.text.as_mut().filter(|s|s.len() < super::MAX_OUTPUT),
            scope, pinned:batch.pinned,
            vars,
            output: &mut |row| {
                Self::push_output(
                    &mut self.output,
                    &mut self.output_size,
                    &mut self.output_dropped,
                    id,
                    row,
                )
            },
            partial: String::new(),
            detached: false,
        };
        // Do not propagate errors before restoring the session selection.
        let result = (|| {
            if key != 0 {
                if batch.plan.is_none() {
                    batch.plan = Some(g::ScriptPlan::new(&adapter,std::mem::take(&mut batch.command))?);
                }
                batch.plan.as_mut().unwrap().advance(&mut self.gdb,&mut adapter)
            } else {
                self.gdb.execute(&mut adapter,&batch.command)?;
                Ok(None)
            }
        })();
        adapter.flush_fragment();
        let detached = adapter.detached;
        self.shared.bindings = saved_bindings;
        if key != 0 {
            if let Some(tid) = self.shared.tid
                && let Ok(scope) = self.contexts.get(key)
                && scope.members.contains_key(&tid)
            {
                scope.frames.insert(tid, self.shared.frame);
            }
            (self.shared.tid, self.shared.frame) = saved;
        }
        if detached {
            self.replace(None);
            self.target_change_script = Some(id);
        }
        match result {
            Err(g::Error::Target(e)) => Err(e),
            Err(e) => Err(e.into()),
            Ok(step) => Ok(step),
        }
    }
}
#[path = "gdb_adapter.rs"]
mod adapter;

#[derive(serde::Serialize)]
pub(super) struct Selection {
    tid: Option<i32>,
    index: u32,
    fallback: &'static str,
}

#[derive(serde::Serialize)]
struct Status<'a> {
    status: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_preserves_raw_text_and_keeps_printing_after_the_limit() {
        let mut text = String::new();
        let mut rows = Vec::new();
        let mut adapter = SessionGdbAdapter {
            target: &mut None,
            vars: &mut Bindings::default(),
            shared: &mut SharedDebugState::default(),
            output: &mut |row| rows.push(row),
            capture: Some(&mut text),
            partial: String::new(),
            detached: false,
            scoped: false,
            interactive: false,
            scope: None, pinned: None,
        };
        adapter.emit("first\n");
        adapter.emit(&"中".repeat(super::super::MAX_OUTPUT / 3));
        adapter.emit("last");
        assert_eq!(rows[0]["text"], "first");
        assert_eq!(rows.last().unwrap()["text"], "last");
        assert!(text.starts_with("first\n中"));
        assert!(text.ends_with("\n* GDB return text truncated at 1 MiB."));
        assert!(!text.contains("truncated for display"));
    }
}
