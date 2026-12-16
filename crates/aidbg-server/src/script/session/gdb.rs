use super::target::api::*;
use super::{State, Target, no_target};
use crate::{Result, error};
use aidbg_gdb::{self as g, GdbHost, NextFallback, SchedulerLocking};

use serde_json::Value;

#[derive(Default)]
pub(super) struct SharedDebugState {
    tid: Option<i32>,
    frame: usize,
    locking: SchedulerLocking,
    fallback: NextFallback,
    pub(super) locked: bool,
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
            self.locked = false;
        }
    }

    pub(super) fn selection(&self) -> Selection {
        Selection {
            tid: self.tid,
            index: self.frame as u32,
            locking: self.locking.name(),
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
    shared: &'a mut SharedDebugState,
    output: &'a mut dyn FnMut(Value),
    detached: bool,
    scoped: bool,
    interactive: bool,
}
impl State {
    pub(super) fn execute_gdb(
        &mut self,
        command: &str,
        id: u64,
        callback: Option<i32>,
        interactive: bool,
    ) -> Result<Value> {
        let saved = (self.shared.tid, self.shared.frame);
        if let Some(tid) = callback {
            self.shared.tid = Some(tid);
            self.shared.frame = 0;
        }
        let mut adapter = SessionGdbAdapter {
            scoped: self.in_pause(),
            interactive,
            target: &mut self.target,
            shared: &mut self.shared,
            output: &mut |row| {
                Self::push_output(
                    &mut self.output,
                    &mut self.output_size,
                    &mut self.output_dropped,
                    id,
                    row,
                )
            },
            detached: false,
        };
        let result = self.gdb.execute(&mut adapter, command);
        let detached = adapter.detached;
        if callback.is_some() {
            (self.shared.tid, self.shared.frame) = saved;
        }
        if detached {
            self.replace(None);
            self.target_change_script = Some(id);
        }
        match result {
            Err(g::Error::Target(e)) => return Err(e),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        Ok(serde_json::to_value(Status {
            status: "completed",
        })
        .expect("serializable Status"))
    }
}
#[path = "gdb_adapter.rs"]
mod adapter;

#[derive(serde::Serialize)]
pub(super) struct Selection {
    tid: Option<i32>,
    index: u32,
    locking: &'static str,
    fallback: &'static str,
}

#[derive(serde::Serialize)]
struct Status<'a> {
    status: &'a str,
}
