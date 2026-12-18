use super::target::api::*;
use super::target::expression::{Bindings,register};
use super::{State, Target, no_target};
use crate::{Result, error};
use aidbg_gdb::{self as g, GdbHost, NextFallback, SchedulerLocking};

use serde_json::Value;

#[derive(Default)]
pub(super) struct SharedDebugState {
    tid: Option<i32>,
    frame: usize,
    bindings: Bindings,
    pub(super) launch_args: Option<String>,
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
    vars: &'a mut Bindings,
    shared: &'a mut SharedDebugState,
    output: &'a mut dyn FnMut(Value),
    capture: Option<&'a mut String>,
    partial: String,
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
        capture: Option<&mut String>,
        explicit: Option<&mut Bindings>,
    ) -> Result<Value> {
        let saved = (self.shared.tid, self.shared.frame);
        if let Some(tid) = callback {
            self.shared.tid = Some(tid);
            self.shared.frame = 0;
        }
        // Explicit JS records are isolated, including an empty record. Only
        // the CLI, MCP and fmt.gdb without a record share target-local state.
        let mut saved_bindings = std::mem::take(&mut self.shared.bindings);
        let vars = explicit.unwrap_or(&mut saved_bindings);
        let mut adapter = SessionGdbAdapter {
            scoped: self.in_pause(),
            interactive,
            target: &mut self.target,
            shared: &mut self.shared,
            capture,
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
        let result = self.gdb.execute(&mut adapter, command);
        adapter.flush_fragment();
        let detached = adapter.detached;
        self.shared.bindings = saved_bindings;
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
