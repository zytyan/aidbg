use super::target::api::*;
use super::target::expression::{Bindings,register};
use super::{State, Target, no_target, ToolReply, oneshot, Ordering};
use aidbg_engine::script::session::inferior::CallValue;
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
    output: &'a mut dyn FnMut(String),
    partial: String,
    detached: bool,
    interactive: bool,
}
pub(super) struct PendingCall {
    tid: i32,
    reply: oneshot::Sender<ToolReply>,
}
impl State {
    pub(super) fn gdb_command(&mut self, request: super::GdbRequest, reply: oneshot::Sender<ToolReply>) {
        let command = request.command.trim();
        if command == "continue" && !self.c.active_ids().is_empty() {
            let result = self.continue_armed();
            self.send_reply(reply, result);
            return;
        }
        if command != "help" && let Err(err) = self.require_idle_call() {
            self.send_reply(reply, Err(err));
            return;
        }
        if let Some(expr) = aidbg_expr::standalone_call(command) {
            match self.start_gdb_call(expr) {
                Ok(tid) => {
                    self.gdb_call = Some(PendingCall { tid, reply });
                    self.calling.store(true, Ordering::Release);
                }
                Err(err) => self.send_reply(reply, Err(err)),
            }
            return;
        }
        let result = self.execute_gdb(command, request.interactive);
        self.send_reply(reply, result);
    }
    fn start_gdb_call(&mut self, expr: &str) -> Result<i32> {
        let (tid, frame) = {
                let Some(Target::Live(live)) = &self.target else { return Err(error("call requires a live target")); };
                let tid = match (self.shared.tid, live.tids().as_slice()) {
                    (Some(tid), _) => tid,
                    (None, [tid]) => *tid,
                    _ => return Err(error("select a thread with thread TID before call")),
                };
                (tid, self.shared.frame as u32)
            };
        let vars = &self.shared.bindings;
            let outcome = self.target.as_mut().ok_or_else(no_target)?
                .eval_bound(&EvalArgs { tid, frame, expr:expr.into() }, vars, true)?;
            if !outcome.called { return Err(error("expected call function(args)")); }
        Ok(tid)
    }
    pub(super) fn finish_gdb_call(&mut self, call: PendingCall, result: Result<CallValue>) {
        self.calling.store(false, Ordering::Release);
        let result = result.and_then(|value| {
            let CallValue::Expression(v) = value else {return Err(error("unexpected target return type"))};
            Self::push_output(&mut self.output, &mut self.output_size, &mut self.output_dropped,
                super::QueuedOutput::fmt(v.text.clone()));
            Ok(serde_json::json!({"status":"completed","tid":call.tid,"result":v}))
        });
        self.send_reply(call.reply, result);
    }
    fn execute_gdb(&mut self, command: &str, interactive: bool) -> Result<Value> {
        let mut saved_bindings = std::mem::take(&mut self.shared.bindings);
        let mut adapter = SessionGdbAdapter {
            interactive,
            target: &mut self.target,
            shared: &mut self.shared,
            vars: &mut saved_bindings,
            output: &mut |row| {
                Self::push_output(
                    &mut self.output,
                    &mut self.output_size,
                    &mut self.output_dropped,
                    super::QueuedOutput::fmt(row),
                )
            },
            partial: String::new(),
            detached: false,
        };
        let result = self.gdb.execute(&mut adapter,command);
        adapter.flush_fragment();
        let detached = adapter.detached;
        self.shared.bindings = saved_bindings;
        self.shared.removed_points.clear();
        if detached { self.replace(None); }
        match result {
            Err(g::Error::Target(e)) => Err(e),
            Err(e) => Err(e.into()),
            Ok(_) => Ok(serde_json::json!({"status":"completed"})),
        }
    }
}
#[path = "gdb_adapter.rs"]
mod adapter;
