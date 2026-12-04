pub use crate::wait::start_server_notifications;
pub(super) mod dwarf;
mod check;
mod core_open;
mod events;
mod execution;
mod files;
mod heap;
mod inferior;
mod inspection;
mod instruction;
mod link;
mod memory;
mod native_value;
mod resources;
use crate::process_io;
mod disassembly_view;
mod source_map;
mod symbol_lookup;
mod syscalls;
mod target;

use self::{
    execution::Execution,
    target::{Event, Live, Lookup, Target},
};
use crate::script_source::{self, MAX_SOURCE_BYTES};
use crate::{Result, error, procfs, regs, rpc::*, script_types};
use rquickjs::{
    CatchResultExt, Context, Ctx, Exception, Function, Module, Object, Promise, Runtime,
    Value as JsValue,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const MAX_OUTPUT: usize = 1024 * 1024;
const TEXT_OUTPUT_BATCH: usize = 16 * 1024;
const MAX_GLOBALS: usize = 1024 * 1024;
const MAX_PENDING: usize = 64;
const MAX_QUEUED_COMMANDS: usize = 32;
const INITIAL_DISPATCH: Duration = Duration::from_millis(100);

fn process_output_size(value: &Value) -> usize {
    value["chunks"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|chunk| chunk[1].as_str().map_or(0, str::len))
        .sum()
}

fn append_exit_status(output: &mut Value, exit: Option<crate::trace::LaunchExit>) {
    match exit {
        Some(crate::trace::LaunchExit::Code(code)) => output["exitCode"] = json!(code),
        Some(crate::trace::LaunchExit::Signal(signal)) => output["exitSignal"] = json!(signal),
        None => {}
    }
}

pub enum Command {
    Run(RunProcessRequest),
    Attach(i32, bool),
    Status,
    Core(OpenCoreRequest),
    ElfInfo(crate::rpc::ElfInfoRequest),
    Script(RunScriptRequest),
    ScriptWait(u64, u32),
    Input(String, std::result::Result<String, String>),
    Snapshot(crate::rpc::SessionSnapshotRequest),
    SnapshotSymbols(String),
    Processes(crate::rpc::ProcessListRequest),
    SyscallTable(Option<u64>, Option<String>),
    SetForkPolicy(String),
    Result(Result<Value>),
}

use crate::wait::{Poller, Wake};

struct Message {
    command: Command,
    reply: oneshot::Sender<ToolReply>,
    submitted: Option<oneshot::Sender<Value>>,
    text_output: bool,
}

type CommandQueue = Arc<Mutex<Option<VecDeque<Message>>>>;

struct CommandReceiver(CommandQueue);

impl CommandReceiver {
    fn pop(&self, opening: bool, checking: bool) -> Option<Message> {
        let mut guard = self.0.lock().unwrap();
        let queue = guard.as_mut()?;
        if opening || checking {
            // Target-changing commands retain FIFO order until the new target is committed.
            let index = queue.iter().position(|message| {
                matches!(message.command, Command::Status)
                    || (checking && matches!(message.command, Command::Input(..)))
            })?;
            queue.remove(index)
        } else {
            queue.pop_front()
        }
    }
}

impl Drop for CommandReceiver {
    fn drop(&mut self) {
        self.0.lock().unwrap().take();
    }
}

pub struct Request {
    reply: oneshot::Receiver<ToolReply>,
    submitted: Option<oneshot::Receiver<Value>>,
    running_wait: Option<u64>,
    wait: Duration,
}

impl Request {
    pub async fn receive(mut self) -> Result<ToolReply> {
        let mut status = "wait_timeout";
        let mut response = if let Some(submitted) = &mut self.submitted {
            match submitted.await {
                Ok(response) => response,
                Err(_) => return Ok(self.reply.await?),
            }
        } else if let Some(id) = self.running_wait {
            json!({"script_id": id})
        } else {
            return Ok(self.reply.await?);
        };
        if self.wait.is_zero() && self.submitted.is_some() {
            status = "accepted";
        }
        // A zero wait still collects the initial dispatch when the session
        // can respond. The bound keeps an uninterrupted JS turn from blocking
        // progress, including when it never reaches its first await.
        let wait = if self.wait.is_zero() { INITIAL_DISPATCH } else { self.wait };
        tokio::select! {
            biased;
            reply = &mut self.reply => Ok(reply?),
            _ = tokio::time::sleep(wait) => {
                let id = response["script_id"].as_u64().unwrap();
                response["status"] = json!(status);
                Ok(ToolReply {
                    result_json: response.to_string().into_bytes(),
                    running_scripts: vec![id],
                    ..Default::default()
                })
            }
        }
    }
}

pub struct Worker {
    wake: Arc<Wake>,
    queue: CommandQueue,
    cancelled: Arc<AtomicBool>,
    running: Arc<Mutex<BTreeSet<u64>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(state_dir: PathBuf, session_id: String) -> Result<Self> {
        let queue = Arc::new(Mutex::new(Some(VecDeque::new())));
        let commands = CommandReceiver(queue.clone());
        let cancelled = Arc::new(AtomicBool::new(false));
        let wake = Wake::new()?;
        let worker_wake = wake.clone();
        let flag = cancelled.clone();
        let running = Arc::new(Mutex::new(BTreeSet::new()));
        let active = running.clone();
        let thread = thread::Builder::new()
            .name("aidbg-session".into())
            .spawn(move || {
                if let Err(err) = run(state_dir, session_id, commands, flag, worker_wake, active) {
                    eprintln!("aidbg session: {err}");
                }
            })?;
        Ok(Self {
            wake,
            queue,
            cancelled,
            running,
            thread: Some(thread),
        })
    }

    pub fn request(&self, command: Command, text_output: bool) -> Result<Request> {
        let (reply, receive) = oneshot::channel();
        let (submitted, submission, running_wait, wait_ms) = match &command {
            Command::Script(request) if request.wait_ms <= 300_000 => {
                let (send, receive) = oneshot::channel();
                (Some(send), Some(receive), None, request.wait_ms)
            }
            Command::ScriptWait(id, wait_ms)
                if *wait_ms <= 300_000 && self.running.lock().unwrap().contains(id) =>
            {
                (None, None, Some(*id), *wait_ms)
            }
            _ => (None, None, None, 0),
        };
        {
            let mut queue = self.queue.lock().unwrap();
            let commands = queue.as_mut().ok_or_else(|| error("debugger session has ended"))?;
            // A completion wait can expire while the session is still in a
            // synchronous JS turn. These abandoned requests must not use up
            // all queue slots before the worker can dispatch again.
            commands.retain(|message| !message.reply.is_closed());
            if commands.len() == MAX_QUEUED_COMMANDS {
                return Err(error("debugger session queue is full"));
            }
            commands.push_back(Message {
                command,
                reply,
                submitted,
                text_output,
            });
        }
        self.wake.notify();
        Ok(Request {
            reply: receive,
            submitted: submission,
            running_wait,
            wait: Duration::from_millis(u64::from(wait_ms)),
        })
    }

    pub fn shutdown(mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.wake.notify();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.wake.notify();
    }
}

struct Waiting {
    timing: Option<crate::snapshot_timing::AsyncWait>,
    script_id: Option<u64>,
    tid: Option<i32>,
    deadline: Instant,
    payload: Value,
}

struct State {
    wake: Arc<Wake>,
    session_id: String,
    target: Option<Target>,
    released_output: VecDeque<(i32, process_io::ProcessIo, Option<crate::trace::LaunchExit>)>,
    follow_fork: bool,
    generation: u64,
    lookup_generation: u64,
    target_change_script: Option<u64>,
    state_dir: PathBuf,
    cancelled: Arc<AtomicBool>,
    waiting: BTreeMap<String, Waiting>,
    next_handler: u64,
    output: VecDeque<ScriptOutput>,
    output_size: usize,
    output_dropped: bool,
    script_outcomes: BTreeMap<u64, &'static str>,
    running: Arc<Mutex<BTreeSet<u64>>>,
    script_waiting: BTreeSet<u64>,
    active_scripts: BTreeSet<u64>,
    target_error: Option<String>,
    signals: BTreeSet<i32>,
    events: events::Queue,
    dispatches: BTreeMap<i32, Vec<u64>>,
    reported_signals: VecDeque<Value>,
    dropped_signals: u64,
    started: Instant,
    source_maps: BTreeMap<u64, source_map::SourceMap>,
    timers: BTreeMap<u64, Instant>,
    next_timer: u64,
}

// The inner epoll belongs to the trace (ptrace notifications and open output
// pipes). The worker adds command/filesystem wakeups. Rebuild only when the
// target changes, even if Linux reuses its fd number.
#[derive(Default)]
struct SessionPoll {
    active: Option<(u64, Option<i32>, Poller)>,
}

impl State {
    fn wait_for_activity(
        &self,
        poll: &mut SessionPoll,
        script_waits: &BTreeMap<u64, ScriptWait>,
    ) -> Result<()> {
        let deadline = self
            .timers
            .values()
            .copied()
            .chain(self.waiting.values().map(|wait| wait.deadline))
            .chain(self.events.next_deadline())
            .chain(script_waits.values().map(|wait| wait.until))
            .min();
        let live = match &self.target {
            Some(Target::Live(live)) => Some(live),
            _ => None,
        };
        if live.is_some_and(Live::software_step_ready) {
            return Ok(());
        }
        let pid = live.map(|live| live.pid);
        if poll
            .active
            .as_ref()
            .is_none_or(|(generation, active_pid, _)| {
                (*generation, *active_pid) != (self.generation, pid)
            })
        {
            let poller = Poller::new()?;
            poller.add(&*self.wake, 0)?;
            if let Some(live) = live {
                poller.add(&live.trace.stops.poller, 1)?;
            }
            poll.active = Some((self.generation, pid, poller));
        }
        poll.active.as_ref().unwrap().2.wait(deadline)?;
        Ok(())
    }

    fn status(&self) -> String {
        use std::fmt::Write;
        let mut text = format!("Session: {}\n", self.session_id);
        text.push_str(&match &self.target {
            Some(Target::Live(live)) => live.describe_status(),
            Some(Target::Core(core)) => {
                let summary = &core.elf_summary;
                let kind = if summary["source"] == "linux_live_kernel_core" {
                    "Linux live kernel core"
                } else {
                    "ELF core"
                };
                let notes = if summary["note_scan"] == "partial" { " (partial scan)" } else { "" };
                let pid = (core.session_pid() > 0)
                    .then(|| format!(" (PID {})", core.session_pid()))
                    .unwrap_or_default();
                format!("Target: core{pid}\nState: core\nELF: {kind}, {} load segments, {} note segments, {} notes{notes}; thread registers {}\n",
                    summary["load_segments"], summary["note_segments"], summary["note_records"],
                    summary["thread_registers"].as_str().unwrap_or("unknown"))
            }
            None => String::from("Target: none\n"),
        });
        let fork = if self.follow_fork { "child" } else { "parent" };
        writeln!(text, "Fork policy: {fork}").unwrap();
        if matches!(self.target, Some(Target::Live(_))) {
            let sigchld = if self.signals.contains(&(nix::libc::SIGCHLD)) {
                "script callback"
            } else {
                "pass to target"
            };
            writeln!(text, "Signal policy: stop on delivery (SIGCHLD: {sigchld})").unwrap();
        }
        writeln!(text, "Pending events: {}", self.events.len()).unwrap();
        let scripts = self
            .active_scripts
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>();
        if !scripts.is_empty() {
            writeln!(text, "Active scripts: {}", scripts.join(", ")).unwrap();
        }
        if !self.signals.is_empty() {
            let names = self
                .signals
                .iter()
                .map(|&number| {
                    nix::sys::signal::Signal::try_from(number)
                        .map_or_else(|_| format!("SIG{number}"), |signal| signal.to_string())
                })
                .collect::<Vec<_>>();
            writeln!(text, "Signal callbacks: {}", names.join(", ")).unwrap();
        }
        if let Some(err) = &self.target_error {
            writeln!(text, "Target error: {err}").unwrap();
        }
        text.truncate(text.trim_end().len());
        text
    }

    fn launch(&mut self, args: RunProcessRequest) -> Result<Value> {
        let pause = args.pause;
        let mut target = crate::snapshot_timing::measure("launch_to_exec", || Live::launch(args))?;
        let scratchpad =
            crate::snapshot_timing::measure("scratchpad", || target.prepare_scratch(None)).or_else(
                |_| {
                    crate::snapshot_timing::count("scratchpad_retry");
                    crate::snapshot_timing::measure("scratchpad_retry", || {
                        target.prepare_scratch(None)
                    })
                },
            );
        if !pause {
            target.resume_initial()?;
        }
        let pid = target.pid;
        let current = target.execution_state();
        let released = self.replace(Some(Target::Live(target)));
        Ok(
            json!({"pid":pid,"state":current,"reason":pause.then_some("exec"),"released":released,"scratchpad":scratchpad.is_ok(),
            "scratchpad_error":scratchpad.err().map(|err|err.to_string())}),
        )
    }

    fn replace(&mut self, target: Option<Target>) -> Vec<i32> {
        let mut released = Vec::new();
        if let Some(Target::Live(mut previous)) = std::mem::replace(&mut self.target, target) {
            released.push(previous.pid);
            if let Some(stdio) = &mut previous.trace.stdio {
                let _ = stdio.drain();
                self.released_output
                    .retain(|(pid, _, _)| *pid != previous.pid);
                self.released_output.push_back((
                    previous.pid,
                    stdio.archive_output(),
                    previous.trace.exit,
                ));
                if self.released_output.len() > 8 {
                    self.released_output.pop_front();
                }
            }
        }
        if let Some(Target::Live(live)) = &mut self.target {
            live.trace.follow_fork = self.follow_fork;
        }
        self.generation += 1;
        self.lookup_generation += 1;
        self.target_change_script = None;
        self.signals.clear();
        self.events.reset();
        self.dispatches.clear();
        self.reported_signals.clear();
        self.dropped_signals = 0;
        self.timers.clear();
        self.target_error = None;
        released
    }

    fn record_script_outcome(&mut self, script_id: u64, outcome: &'static str) {
        self.running.lock().unwrap().remove(&script_id);
        self.script_outcomes.insert(script_id, outcome);
        if self.script_outcomes.len() > 512 {
            self.script_outcomes.pop_first();
        }
    }

    fn log(&mut self, script_id: u64, value: Value) {
        let outcome = match value["kind"].as_str() {
            Some("script_complete") => Some("completed"),
            Some("script_error") => Some("failed"),
            _ => None,
        };
        if let Some(outcome) = outcome {
            self.record_script_outcome(script_id, outcome);
        }
        let json = value.to_string().into_bytes();
        if json.len() > MAX_OUTPUT {
            self.output_dropped = true;
            return;
        }
        while self.output_size + json.len() + 16 > MAX_OUTPUT {
            let Some(oldest) = self.output.pop_front() else {
                self.output_dropped = true;
                return;
            };
            self.output_size -= oldest.json.len() + 16;
            self.output_dropped = true;
        }
        self.output_size += json.len() + 16;
        self.output.push_back(ScriptOutput { script_id, json });
    }

    fn complete_callback(
        &mut self,
        tid: i32,
        token: u64,
        pause: Option<bool>,
        pass: Option<bool>,
        counts: &Value,
    ) {
        let Some(sequences) = self
            .dispatches
            .get(&tid)
            .filter(|sequences| sequences.first() == Some(&token))
        else {
            return;
        };
        let interested = sequences
            .iter()
            .any(|&sequence| self.events.interested(sequence));
        let pause = pause.or(interested
            .then_some(true)
            .filter(|_| sequences.iter().any(|&seq| self.events.is_breakpoint(seq))));
        let Some(Target::Live(live)) = &mut self.target else {
            return;
        };
        live.finish_callback(tid, pause, pass);
        let held = live.paused.contains(&tid);
        let mut summaries = Vec::new();
        for sequence in self.dispatches.remove(&tid).unwrap() {
            live.track_stop(tid, sequence);
            let hits = counts[sequence.to_string()].as_u64();
            self.events.complete(sequence, held, hits);
            if let Some((id, hits)) = self
                .events
                .row(sequence)
                .and_then(|row| row["breakpointId"].as_u64())
                .zip(hits)
            {
                live.record_point_hits(id as u32, hits);
            }
            if held
                && let Some(row) = self.events.row(sequence)
                && let Some(summary) = live.stop_summary(tid, row)
            {
                summaries.push((sequence, summary));
            }
            if let Some(report) = self
                .reported_signals
                .iter_mut()
                .find(|row| row["sequence"] == sequence)
            {
                report["paused"] = json!(held);
            }
        }
        self.events.trim_history();
        for (sequence, text) in summaries {
            self.log(
                0,
                json!({"kind":"stop_summary", "text":text, "sequence":sequence, "tid":tid}),
            );
        }
    }

    fn wait_timing(
        &self,
        script: Option<u64>,
        phase: &'static str,
    ) -> Option<crate::snapshot_timing::AsyncWait> {
        let script = script?;
        let request = self.source_maps.get(&script)?.request_id?;
        Some(crate::snapshot_timing::AsyncWait::new(
            request, script, phase,
        ))
    }

    fn register_event(&mut self, args: Value) -> Result<Value> {
        let request: events::Request = serde_json::from_value(args.clone())?;
        self.target.as_mut().ok_or_else(no_target)?.live()?;
        let target = &self.target;
        let timing = self.wait_timing(request.script_id, "event");
        let (id, resume) = self.events.register(&request, timing, |tid, sequence| {
            matches!(target.as_ref(), Some(Target::Live(live)) if live.holds_stop(tid, sequence))
        })?;
        if let Some((tid, token)) = args["handoffTid"].as_i64().zip(args["handoff"].as_u64()) {
            if self
                .dispatches
                .get(&(tid as i32))
                .and_then(|values| values.first())
                .copied()
                != Some(token)
            {
                self.events.remove(id);
                return Err(error("the callback no longer controls this stop"));
            }
            let pass = args["pass"].as_bool();
            self.complete_callback(
                tid as i32,
                token,
                Some(pass.is_none()),
                pass,
                &args["counts"],
            );
        }
        if resume {
            let live = self.target.as_mut().unwrap().live()?;
            if let Err(err) = live.continue_threads(request.tid) {
                self.events.remove(id);
                return Err(err);
            }
        }
        Ok(json!(id))
    }

    fn report_error(
        &mut self,
        id: Option<u64>,
        kind: &str,
        message: String,
        stack: Option<String>,
    ) {
        self.report_script_error(id, kind, message, stack, None);
    }

    fn report_script_error(
        &mut self,
        id: Option<u64>,
        kind: &str,
        mut message: String,
        stack: Option<String>,
        detail: Option<Value>,
    ) {
        if let Some(detail) = &detail
            && detail["code"] == "SCRIPT_OUT_OF_MEMORY"
        {
            message = format!(
                "SCRIPT_OUT_OF_MEMORY (heap {} of {} bytes, server total {} bytes, available {} bytes, heap may increase by {} bytes). Use dbg.setScriptHeapLimit(bytes).",
                detail["used_bytes"],
                detail["limit_bytes"],
                detail["server_total_bytes"],
                detail["server_available_bytes"],
                detail["additional_bytes"],
            );
        } else if let Some(detail) = &detail {
            message = format!(
                "{} after {} ms (limit {} ms, {} target bytes read in {})",
                detail["code"].as_str().unwrap(),
                detail["elapsed_ms"],
                detail["limit_ms"],
                detail["bytes_read"],
                detail["phase"].as_str().unwrap(),
            );
        }
        let mut report = json!({"kind":kind,"error":message,"message":message});
        if let Some(detail) = detail {
            report["diagnostic"] = detail;
        }
        let mut origin = None;
        if let Some(stack) = stack {
            let (stack, script, location) = source_map::remap(&stack, &self.source_maps);
            origin = script;
            report["stack"] = json!(stack);
            if let Some(location) = location {
                if let Some(line) = script
                    .and_then(|id| self.source_maps.get(&id))
                    .and_then(|map| map.source_line(location.line))
                {
                    report["sourceLine"] = json!(line);
                }
                report["file"] = json!(location.file);
                report["line"] = json!(location.line);
                report["column"] = json!(location.column);
            }
        }
        let id = id.or(origin);
        if let Some(id) = id {
            report["scriptId"] = json!(id);
        }
        self.log(id.unwrap_or_default(), report);
    }

    fn operation(&mut self, op: &str, args: Value) -> Result<Value> {
        match op {
            "elfInfo" => Target::elf_info(self.target.as_ref(), &serde_json::from_value(args)?),
            "clock" => Ok(json!(self.started.elapsed().as_millis() as u64)),
            "monotonic" => Ok(json!(self.started.elapsed().as_secs_f64() * 1000.0)),
            "reportError" => {
                self.report_error(
                    None,
                    args["kind"].as_str().unwrap_or("callback_error"),
                    args["message"]
                        .as_str()
                        .unwrap_or("script callback failed")
                        .into(),
                    args["stack"].as_str().map(str::to_owned),
                );
                Ok(Value::Null)
            }
            "setTimer" => {
                if self.timers.len() >= 1024 {
                    return Err(error("too many pending script timers"));
                }
                let ms = args["ms"]
                    .as_u64()
                    .filter(|&ms| ms <= 86_400_000)
                    .ok_or_else(|| error("timer duration must be in 0..=86400000 milliseconds"))?;
                self.next_timer += 1;
                self.timers
                    .insert(self.next_timer, Instant::now() + Duration::from_millis(ms));
                Ok(json!(self.next_timer))
            }
            "clearTimer" => {
                if let Some(id) = args["id"].as_u64() {
                    self.timers.remove(&id);
                }
                Ok(Value::Null)
            }
            "eventWait" => self.register_event(args),
            "waitOutput" => {
                let tid = args["tid"]
                    .as_i64()
                    .and_then(|tid| i32::try_from(tid).ok())
                    .filter(|&tid| tid > 0)
                    .ok_or_else(|| error("invalid thread ID"))?;
                let (stdio, exit, released, ended) = match self.target.as_mut() {
                    Some(Target::Live(live))
                        if live.pid == tid || live.trace.threads.contains_key(&tid) =>
                    {
                        (
                            live.trace
                                .stdio
                                .as_mut()
                                .ok_or_else(|| error("target has no captured output"))?,
                            live.trace.exit,
                            false,
                            live.trace.threads.is_empty(),
                        )
                    }
                    _ => self
                        .released_output
                        .iter_mut()
                        .find(|(pid, _, _)| *pid == tid)
                        .map(|(_, stdio, exit)| (stdio, *exit, true, exit.is_some()))
                        .ok_or_else(|| error("target has no captured output"))?,
                };
                stdio.drain()?;
                let (mut result, drained) = stdio.wait_output();
                result["released"] = json!(released);
                result["ended"] = json!(ended && drained);
                if drained {
                    append_exit_status(&mut result, exit);
                }
                Ok(result)
            }
            "ask" => {
                if self.waiting.len() >= MAX_PENDING {
                    return Err(error("too many waiting input handlers"));
                }
                let payload = &args["payload"];
                if !payload.is_object() && !payload.is_array() {
                    return Err(error("ask requires a JSON object or array"));
                }
                if payload.to_string().len() > 16 * 1024 {
                    return Err(error("ask payload exceeds 16 KiB"));
                }
                let timeout = args["timeoutMs"]
                    .as_u64()
                    .unwrap_or(events::DEFAULT_TIMEOUT_MS);
                if timeout > 86_400_000 {
                    return Err(error("timeoutMs must be in 0..=86400000"));
                }
                let tid = args["tid"].as_i64().map(i32::try_from).transpose()?;
                self.next_handler += 1;
                let handler = format!("input-{}", self.next_handler);
                self.waiting.insert(
                    handler.clone(),
                    Waiting {
                        timing: self.wait_timing(args["scriptId"].as_u64(), "input"),
                        script_id: args["scriptId"].as_u64(),
                        tid,
                        payload: payload.clone(),
                        deadline: Instant::now() + Duration::from_millis(timeout),
                    },
                );
                Ok(json!(handler))
            }
            "signal" => {
                self.target
                    .as_mut()
                    .ok_or_else(no_target)?
                    .live()?
                    .verify()?;
                let signal = signal_number(&args["signal"])?;
                if args["remove"] == true {
                    self.signals.remove(&signal);
                } else {
                    self.signals.insert(signal);
                }
                Ok(json!(signal))
            }
            "ownsReleasedOutput" => Ok(json!(
                self.target.is_none()
                    && self.target_change_script.is_some()
                    && args["id"].as_u64() == self.target_change_script
                    && args["generation"].as_u64().and_then(|g| g.checked_add(1))
                        == Some(self.generation)
            )),
            "callbackDone" => {
                if args["generation"].as_u64() == Some(self.generation)
                    && let Some(tid) = args["tid"].as_i64().and_then(|tid| i32::try_from(tid).ok())
                    && let Some(token) = args["token"].as_u64()
                {
                    self.complete_callback(
                        tid,
                        token,
                        args["pause"].as_bool(),
                        args["pass"].as_bool(),
                        &args["counts"],
                    );
                }
                Ok(Value::Null)
            }
            "passSignal" => {
                if args["generation"].as_u64() != Some(self.generation) {
                    return Err(error("this signal stop is no longer pending"));
                }
                let tid = args["tid"]
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| error("invalid thread ID"))?;
                let sequence = serde_json::from_value(args["sequence"].clone())?;
                let pass = args["pass"]
                    .as_bool()
                    .ok_or_else(|| error("expected a boolean signal decision"))?;
                self.target
                    .as_mut()
                    .ok_or_else(no_target)?
                    .live()?
                    .pass_signal(tid, sequence, pass)?;
                Ok(Value::Null)
            }
            "log" => {
                let id = args["id"]
                    .as_u64()
                    .ok_or_else(|| error("invalid script ID"))?;
                self.log(id, args["value"].clone());
                Ok(Value::Null)
            }
            "setForkPolicy" => {
                self.follow_fork = match args["mode"].as_str() {
                    Some("parent") => false,
                    Some("child") => true,
                    Some("both") => {
                        return Err(error(
                            "NotSupport: following both processes requires multi-instance debugging",
                        ));
                    }
                    _ => return Err(error("expected parent or child")),
                };
                if let Some(Target::Live(live)) = &mut self.target {
                    live.trace.follow_fork = self.follow_fork;
                }
                Ok(Value::Null)
            }
            "detach" => {
                let script_id = args["scriptId"].as_u64();
                self.target.as_mut().ok_or_else(no_target)?.operation(
                    op,
                    args,
                    &self.state_dir,
                    &self.cancelled,
                )?;
                let released = self.replace(None);
                if let Some(pid) = released.first() {
                    self.target_change_script = script_id;
                    self.log(script_id.unwrap_or_default(),
                        json!({"kind":"operation_result","text":format!("Detached from PID {pid}.")}));
                }
                Ok(Value::Null)
            }
            "kill" => {
                let signal = if args.get("signal").is_some() {
                    signal_number(&args["signal"])?
                } else {
                    nix::libc::SIGKILL
                };
                let live = self.target.as_mut().ok_or_else(no_target)?.live()?;
                let pid = live.pid;
                let result = live.kill_and_detach(signal);
                if live.trace.threads.is_empty() {
                    self.replace(None);
                    self.target_change_script = args["scriptId"].as_u64();
                }
                let exited = result?;
                let text = if exited && signal == nix::libc::SIGKILL {
                    format!("Killed process {pid}.")
                } else if exited {
                    format!("Sent signal {signal} to PID {pid}. The process exited.")
                } else {
                    format!(
                        "Sent signal {signal} to PID {pid} and detached. Exit has not been confirmed."
                    )
                };
                self.log(
                    args["scriptId"].as_u64().unwrap_or_default(),
                    json!({"kind":"operation_result","text":text}),
                );
                Ok(Value::Null)
            }
            "typeOfVar" => {
                let result = self.target.as_mut().ok_or_else(no_target)?.operation(
                    op,
                    args,
                    &self.state_dir,
                    &self.cancelled,
                )?;
                if let Some(text) = result["diagnostic"].as_str() {
                    self.log(
                        0,
                        json!({"kind":"diagnostic","code":"DWARF_LOOKUP_LIMIT","text":text}),
                    );
                }
                Ok(result["graph"].clone())
            }
            _ => self.target.as_mut().ok_or_else(no_target)?.operation(
                op,
                args,
                &self.state_dir,
                &self.cancelled,
            ),
        }
    }

    fn send_reply(
        &mut self,
        reply: oneshot::Sender<ToolReply>,
        mut result: Result<Value>,
        pending: &[Pending<'_>],
        text_output: bool,
    ) {
        if !reply.is_closed() {
            if let Ok(value) = &mut result
                && matches!(value["status"].as_str(), Some("accepted" | "wait_timeout"))
                && let Some(outcome) = value["script_id"]
                    .as_u64()
                    .and_then(|id| self.script_outcomes.get(&id))
            {
                value["status"] = json!(outcome);
            }
            let (mut message, collected) =
                crate::snapshot_timing::measure("reply_encoding", || {
                    self.tool_reply(result, pending, true, text_output)
                });
            let mut stream_budget = if text_output { 8 * 1024 } else { 64 * 1024 };
            let output_cursor = match self.target.as_ref() {
                Some(Target::Live(live)) => live.trace.stdio.as_ref().map(|stdio| {
                    let (mut value, cursor) = stdio.mcp_output(text_output, stream_budget);
                    stream_budget = stream_budget.saturating_sub(process_output_size(&value));
                    value["pid"] = json!(live.pid);
                    append_exit_status(&mut value, live.trace.exit);
                    message.process_output_json = value.to_string().into_bytes();
                    cursor
                }),
                _ => None,
            };
            let mut released_cursors = Vec::new();
            if text_output {
                let mut released = Vec::new();
                for (index, (pid, stdio, _)) in self.released_output.iter().enumerate() {
                    let (mut value, cursor) = stdio.mcp_output(true, stream_budget);
                    stream_budget = stream_budget.saturating_sub(process_output_size(&value));
                    if value["more"] == true
                        || value["chunks"]
                            .as_array()
                            .is_some_and(|chunks| !chunks.is_empty())
                        || value["truncated"] == true
                    {
                        value["pid"] = json!(pid);
                        released.push(value);
                        released_cursors.push((index, cursor));
                    }
                }
                if !released.is_empty() {
                    let mut process = serde_json::from_slice::<Value>(&message.process_output_json)
                        .unwrap_or_default();
                    process["released"] = json!(released);
                    message.process_output_json = process.to_string().into_bytes();
                }
            }
            match reply.send(message) {
                Ok(()) => {
                    for (index, cursor) in released_cursors {
                        self.released_output[index].1.acknowledge(cursor);
                    }
                    if let Some(cursor) = output_cursor
                        && let Some(Target::Live(live)) = self.target.as_mut()
                        && let Some(stdio) = &mut live.trace.stdio
                    {
                        stdio.acknowledge(cursor);
                    }
                }
                Err(mut message) => {
                    if text_output {
                        message.script_output.pop();
                    }
                    self.output_size += message
                        .script_output
                        .iter()
                        .map(|row| row.json.len() + 16)
                        .sum::<usize>();
                    for (position, row) in collected.into_iter().zip(message.script_output) {
                        self.output.insert(position, row);
                    }
                    self.output_dropped |= message.output_dropped;
                    self.reported_signals =
                        serde_json::from_slice(&message.signals_json).unwrap_or_default();
                }
            }
        }
    }

    fn tool_reply(
        &mut self,
        result: Result<Value>,
        pending: &[Pending<'_>],
        collect_output: bool,
        text_output: bool,
    ) -> (ToolReply, Vec<usize>) {
        let (result_json, error) = match result {
            Ok(value) => (value.to_string().into_bytes(), None),
            Err(err) => (Vec::new(), Some(err.to_string())),
        };
        let mut script_output = Vec::new();
        let mut collected = Vec::new();
        let mut bytes = 0;
        let mut more = false;
        for position in 0..if collect_output { self.output.len() } else { 0 } {
            let row = self.output.pop_front().unwrap();
            let size = row.json.len() + 16;
            let reserved = self.script_waiting.contains(&row.script_id);
            // Keep a single preformatted entry intact, even if it exceeds the batch budget.
            if !reserved
                && (!text_output || bytes == 0 || bytes + size <= TEXT_OUTPUT_BATCH)
                && !more
            {
                self.output_size -= size;
                bytes += size;
                collected.push(position);
                script_output.push(row);
            } else {
                more |= text_output;
                self.output.push_back(row);
            }
        }
        if text_output {
            let target = match &self.target {
                Some(Target::Live(live)) => {
                    json!({"pid": live.pid, "state": live.execution_state()})
                }
                Some(Target::Core(core)) => json!({"pid": core.session_pid(), "state": "core"}),
                None => Value::Null,
            };
            let events = self
                .events
                .pending()
                .map(|row| {
                    let mut summary = serde_json::Map::new();
                    for key in [
                        "sequence",
                        "kind",
                        "tid",
                        "paused",
                        "breakpointId",
                        "address",
                        "faultAddress",
                        "signalName",
                        "scope",
                        "code",
                        "signal",
                        "parentPid",
                        "executable",
                        "before",
                        "after",
                        "hitCount",
                        "reason",
                        "name",
                        "number",
                        "phase",
                    ] {
                        if let Some(value) = row.get(key) {
                            summary.insert(key.into(), value.clone());
                        }
                    }
                    summary
                })
                .collect::<Vec<_>>();
            script_output.push(ScriptOutput {
                script_id: 0,
                json: json!({"kind":"session_presentation","target":target,"events":events,
                    "inputScripts": self.waiting.iter().filter_map(|(handler, wait)|
                        wait.script_id.map(|id| (handler, id))).collect::<BTreeMap<_, _>>(),
                    "outcomes": self.script_outcomes, "outputDropped": self.output_dropped, "moreOutput": more})
                .to_string()
                .into_bytes(),
            });
        }
        (
            ToolReply {
                result_json,
                error,
                paused_threads: match &self.target {
                    Some(Target::Live(live)) => {
                        live.paused.union(&live.callbacks).copied().collect()
                    }
                    _ => Vec::new(),
                },
                paused_stops_json: match &self.target {
                    Some(Target::Live(live)) => json!(live.paused_stops()).to_string().into_bytes(),
                    _ => Vec::new(),
                },
                waiting_inputs: self
                    .waiting
                    .iter()
                    .map(|(handler, state)| WaitingInput {
                        handler: handler.clone(),
                        tid: state.tid,
                        payload_json: state.payload.to_string().into_bytes(),
                    })
                    .collect(),
                script_output,
                output_dropped: collect_output && std::mem::take(&mut self.output_dropped),
                running_scripts: pending.iter().map(|script| script.id).collect(),
                target_error: self.target_error.clone(),
                waiting_events_json: json!(self.events.status(text_output))
                    .to_string()
                    .into_bytes(),
                signals_json: if collect_output {
                    json!(self.reported_signals.drain(..).collect::<Vec<_>>())
                        .to_string()
                        .into_bytes()
                } else {
                    Vec::new()
                },
                pending_events: self.events.len() as u32,
                dropped_events: self.events.dropped(),
                dropped_signals: self.dropped_signals,
                event_queue_full: self.events.len() >= events::QUEUE_LIMIT,
                process_output_json: Vec::new(),
                elf_summary_json: Vec::new(),
                server_version: None,
            },
            collected,
        )
    }
}

fn no_target() -> Box<dyn std::error::Error + Send + Sync> {
    error(
        "No active target. After kill or detach the session has released the process. Check status, or select a target with run, attach or core_open.",
    )
}

fn signal_number(signal: &Value) -> Result<i32> {
    if let Some(n) = signal.as_i64() {
        if (1..=64).contains(&n) {
            return Ok(n as i32);
        }
    }
    if let Some(name) = signal.as_str() {
        let name = name.to_ascii_uppercase();
        let name = if name.starts_with("SIG") {
            name
        } else {
            format!("SIG{name}")
        };
        if let Ok(signal) = name.parse::<nix::sys::signal::Signal>() {
            return Ok(signal as i32);
        }
    }
    Err(error("unknown signal"))
}

struct ScriptWait {
    until: Instant,
    response: Value,
    reply: oneshot::Sender<ToolReply>,
    text_output: bool,
}

struct Pending<'js> {
    id: u64,
    generation: u64,
    module: Module<'js, rquickjs::module::Evaluated>,
    promise: Promise<'js>,
    declarations: String,
}

#[derive(Default)]
struct Exports {
    modules: BTreeMap<u64, String>,
    keys: BTreeMap<String, u64>,
}

impl Exports {
    fn declarations(&self) -> String {
        use std::fmt::Write;
        let mut text = String::from("interface AidbgGlobals {\n");
        for (key, id) in &self.keys {
            let key = serde_json::to_string(key).unwrap();
            let _ = writeln!(
                text,
                "readonly {key}: (typeof import(\"aidbg-export-{id}\"))[{key}];"
            );
        }
        text.push_str("}\n");
        for (id, declarations) in &self.modules {
            let _ = writeln!(
                text,
                "declare module \"aidbg-export-{id}\" {{\n{declarations}\n}}"
            );
        }
        text
    }

    fn merge(&mut self, id: u64, keys: Vec<String>, definitions: String) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut next = self.keys.clone();
        next.extend(keys.into_iter().map(|key| (key, id)));
        let active: BTreeSet<_> = next.values().copied().collect();
        let bytes = definitions.len()
            + next.keys().map(|key| key.len() + 80).sum::<usize>()
            + self
                .modules
                .iter()
                .filter(|(id, _)| active.contains(id))
                .map(|(_, definitions)| definitions.len())
                .sum::<usize>();
        if bytes > MAX_GLOBALS {
            return Err(error("export declarations exceed the session limit"));
        }
        self.keys = next;
        self.modules.retain(|id, _| active.contains(id));
        self.modules
            .insert(id, definitions.replace("export declare ", "export "));
        Ok(())
    }
}

fn run(
    state_dir: PathBuf,
    session_id: String,
    commands: CommandReceiver,
    cancelled: Arc<AtomicBool>,
    wake: Arc<Wake>,
    running: Arc<Mutex<BTreeSet<u64>>>,
) -> Result<()> {
    let mut poll = SessionPoll::default();
    let execution = Rc::new(Execution::new());
    let flag = cancelled.clone();
    let runtime = Runtime::new()?;
    files::install(&runtime);
    runtime.set_memory_limit(heap::DEFAULT_LIMIT);
    runtime.set_max_stack_size(512 * 1024);
    let context = Context::full(&runtime)?;
    let watchdog = execution.clone();
    let raw_context = context.as_raw();
    // This session runs JavaScript only in this context, which outlives all
    // evaluations and pending job dispatches that can invoke the watchdog.
    runtime.set_interrupt_handler(Some(Box::new(move || unsafe {
        watchdog.interrupted(&flag, raw_context.as_ptr())
    })));
    let state = Rc::new(RefCell::new(State {
        session_id,
        wake: wake.clone(),
        target: None,
        released_output: VecDeque::new(),
        follow_fork: false,
        generation: 0,
        lookup_generation: 0,
        target_change_script: None,
        state_dir,
        cancelled: cancelled.clone(),
        waiting: BTreeMap::new(),
        next_handler: 0,
        output: VecDeque::new(),
        output_size: 0,
        output_dropped: false,
        script_outcomes: BTreeMap::new(),
        running,
        script_waiting: BTreeSet::new(),
        active_scripts: BTreeSet::new(),
        target_error: None,
        signals: BTreeSet::new(),
        events: events::Queue::default(),
        dispatches: BTreeMap::new(),
        reported_signals: VecDeque::new(),
        dropped_signals: 0,
        started: Instant::now(),
        source_maps: BTreeMap::new(),
        timers: BTreeMap::new(),
        next_timer: 0,
    }));
    let declarations = format!(
        "{}\n{}",
        script_types::declarations(),
        script_types::NODE_DECLARATIONS
    );
    let checker = check::Checker::new(declarations, wake.clone())?;
    let mut checking: Option<check::Checking> = None;
    let result = context.with(|ctx| {
        ctx.store_userdata(files::Jobs::new(wake.clone())).map_err(|_| error("cannot initialize filesystem jobs"))?;
        let mut pending = Vec::new();
        let mut exports = Exports::default();
        let mut next_script = 0;
        let mut opening: Option<core_open::Opening> = None;
        let mut script_waits = BTreeMap::<u64, ScriptWait>::new();
        ctx.store_userdata(heap::Heap::default())
            .map_err(|_| error("could not register the script heap quota"))?;
        let host = state.clone();
        let metering = execution.clone();
        let operation = Function::new(ctx.clone(), move |ctx: Ctx<'_>, op:String, args:String| {
            let result = serde_json::from_str::<Value>(&args).map_err(Into::into)
                .and_then(|mut args| {
                    let mut state = host.borrow_mut();
                    if matches!(op.as_str(), "ask" | "eventWait" | "detach" | "kill") {
                        if let Some(stack) = args["scriptStack"].as_str() {
                            let script = source_map::origin(stack, |id| state.active_scripts.contains(&id));
                            args["scriptId"] = json!(script);
                        }
                    }
                    crate::snapshot_timing::measure("debugger_api", || state.operation(&op, args))
                });
            match result {
                Ok(value) => {
                    let bytes = match op.as_str() {
                        "read" | "readPrefix" => value.as_array().map_or(0, |bytes| bytes.len() as u64),
                        "xref" => value["scanned_bytes"].as_u64().unwrap_or_default(),
                        _ => 0,
                    };
                    metering.read(bytes);
                    Ok(value.to_string())
                },
                Err(err) => {
                    let message = err.to_string();
                    if let Some(reason) = message.strip_prefix("NotSupport: ") {
                        let exception = Exception::from_message(ctx.clone(), reason)?;
                        exception.as_object().set("name", "NotSupport")?;
                        Err(exception.throw())
                    } else { Err(Exception::throw_message(&ctx, &message)) }
                }
            }
        })?;
        let api: Object = ctx.eval(include_str!("session/runtime.js")).catch(&ctx).map_err(|err| error(err.to_string()))?;
        let initialize: Function = api.get("initialize")?;
        let generation_state = state.clone();
        let generation = Function::new(ctx.clone(), move || generation_state.borrow().generation)?;
        let address_state = state.clone();
        let address_generation = Function::new(ctx.clone(), move || address_state.borrow().lookup_generation)?;
        let background = snapshot_worker(&ctx,state.clone())?;
        let lookup = lookup_worker(&ctx, state.clone())?;
        let search = memory::core_search(&ctx, state.clone(), execution.clone())?;
        initialize.call::<_, ()>((operation, regs::ARCH, generation, background, search, lookup, address_generation))?;
        inspection::install(&ctx, &api, &state)?;
        disassembly_view::install(&ctx, &api, &state)?;
        memory::install(&ctx, &api, &state, &execution)?;
        native_value::install(&ctx, &api)?;
        let dispatch: Function = api.get("dispatch")?;
        let event_result: Function = api.get("eventResult")?;
        let poll_output: Function = api.get("pollOutput")?;
        let fire_timer: Function = api.get("fireTimer")?;
        let input: Function = api.get("input")?;
        let publish: Function = api.get("publish")?;
        let reset: Function = api.get("reset")?;
        let mut current_generation = 0;
        while !cancelled.load(Ordering::Relaxed) {
            wake.clear()?;
            execution.begin(false, "callback");
            tick(&state, &dispatch, &input, &ctx)?;
            poll_output.call::<_, ()>(())?;
            fire_timers(&state,&fire_timer)?;
            files::poll(&ctx)?;
            pump(&ctx, &state, &publish, &mut exports, &mut pending, &execution)?;
            resolve_events(&state,&event_result)?;
            pump(&ctx, &state, &publish, &mut exports, &mut pending, &execution)?;
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            let mut state_ref = state.borrow_mut();
            let ready_waits: Vec<_> = script_waits.extract_if(.., |id, wait| {
                let awaiting_input = state_ref.waiting.values().any(|input| input.script_id == Some(*id));
                let status = state_ref.script_outcomes.get(id).copied()
                    .or_else(|| (awaiting_input || Instant::now() >= wait.until).then_some("wait_timeout"));
                if let Some(status) = status {
                    wait.response["status"] = json!(status);
                }
                wait.reply.is_closed() || status.is_some()
            }).collect();
            for (id, wait) in ready_waits {
                state_ref.script_waiting.remove(&id);
                state_ref.send_reply(wait.reply, Ok(wait.response), &pending, wait.text_output);
            }
            drop(state_ref);
            let mut checked = None;
            let message = if let Some(result) = checking.as_mut().and_then(check::Checking::poll) {
                let message = checking.take().unwrap().message;
                match result {
                    Ok(value) => checked = Some(value),
                    Err(err) => {
                        state.borrow_mut().send_reply(message.reply, Err(err), &pending, message.text_output);
                        continue;
                    }
                }
                Some(message)
            } else if let Some(result) = opening.as_mut().and_then(core_open::Opening::poll) {
                let job = opening.take().unwrap();
                let Some(message) = job.commit(result, &mut state.borrow_mut()) else { continue };
                Some(message)
            } else {
                commands.pop(opening.is_some(), checking.is_some())
            };
            let Some(Message { mut command, reply, mut submitted, text_output }) = message else {
                if !cancelled.load(Ordering::Relaxed) {
                    state.borrow().wait_for_activity(&mut poll, &script_waits)?;
                }
                continue;
            };
            if cancelled.load(Ordering::Relaxed) || reply.is_closed() { continue; }
            if matches!(command, Command::Status) {
                let _timing = crate::snapshot_timing::begin("status", None);
                let mut state = state.borrow_mut();
                let mut text = crate::snapshot_timing::measure("status", || state.status());
                if opening.is_some() { text.push_str("\nOpening core"); }
                let mut response = state.tool_reply(Ok(json!(text)), &pending, false, text_output).0;
                if let Some(Target::Core(core)) = &state.target {
                    response.elf_summary_json = serde_json::to_vec(&core.elf_summary).unwrap();
                }
                let _ = reply.send(response);
                continue;
            }
            if let Command::Core(args) = command {
                let reply = Arc::new(reply);
                match core_open::start(args, &reply, cancelled.clone(), wake.clone()) {
                    Ok(result) => opening = Some(core_open::Opening::new(result, reply, text_output, state.borrow().generation)),
                    Err(err) => state.borrow_mut().send_reply(Arc::into_inner(reply).unwrap(), Err(err), &pending, text_output),
                }
                continue;
            }
            execution.begin(false, "callback");
            let wait_ms = match &command {
                Command::Script(request) => request.wait_ms,
                Command::ScriptWait(_,ms) => *ms,
                _ => 0,
            };
            let snapshot_output = |snapshot: Value| {
                if text_output { Value::String(crate::presentation::snapshot_text(&snapshot)) } else { snapshot }
            };
            let (operation,script_id) = match &command {
                Command::Run(_) => ("run",None), Command::Attach(..) => ("attach",None),
                Command::ElfInfo(_) => ("elf_info",None),
                Command::Core(_) => ("core_open",None), Command::Snapshot(..) => ("snapshot",None), Command::SnapshotSymbols(_) => ("snapshot_symbols",None),
                Command::Script(..) => ("script_run",Some(next_script)),
                Command::ScriptWait(id,_) => ("script_wait",Some(*id)),
                Command::Input(..) => ("input",None), Command::Processes(_) => ("ps",None),
                Command::SyscallTable(..) => ("syscall_table",None), Command::SetForkPolicy(_) => ("set_fork_policy",None),
                Command::Status => ("status",None), Command::Result(_) => ("result",None),
            };
            let mut _timing = match &mut checked {
                Some(job) => {
                    let mut timing = job.script.timing.take();
                    if let Some(t) = &mut timing { t.resume(); }
                    timing
                }
                None => crate::snapshot_timing::begin(operation,script_id),
            };
            if let Command::Script(request) = &mut command
                && checked.is_none() && wait_ms <= 300_000
            {
                let job = (|| {
                    let run = request.run.take();
                    let src = match (request.src.take(), request.server.take()) {
                        (None, Some(path)) => script_source::read(Path::new(&path))
                            .map_err(|err| error(format!("cannot read server script {path:?}: {err}")))?,
                        (Some(src), None) => src,
                        _ => return Err(error("supply exactly one of src or server")),
                    };
                    if src.len() > MAX_SOURCE_BYTES { return Err(error("script source exceeds 64 KiB")); }
                    if run.is_none() && pending.len() >= MAX_PENDING { return Err(error("too many running scripts")); }
                    let mut response = json!({});
                    if let Some(run) = run {
                        response["run"] = state.borrow_mut().launch(run)?;
                        sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
                        pump(&ctx, &state, &publish, &mut exports, &mut pending, &execution)?;
                    }
                    let generation = current_generation;
                    let id = next_script;
                    next_script += 1;
                    let current = state.borrow();
                    checker.submit(check::Submission {
                        id, src, response, generation, lookup_generation:current.lookup_generation,
                        globals:exports.declarations(), timing:_timing.take(),
                    }, &current)
                })();
                match job {
                    Ok(result) => checking = Some(check::Checking {
                        message: Message {command,reply,submitted,text_output}, result,
                    }),
                    Err(err) => state.borrow_mut().send_reply(reply, Err(err), &pending, text_output),
                }
                continue;
            }
            let result = (|| -> Result<Value> {
                if wait_ms > 300_000 { return Err(error("wait_ms must be in 0..=300000")); }
                match command {
                    Command::Run(args) => state.borrow_mut().launch(args),
                    Command::Status => unreachable!(),
                    Command::Attach(pid, pause) => {
                        let existing = matches!(&state.borrow().target, Some(Target::Live(live)) if live.pid == pid && live.verify().is_ok());
                        if !existing {
                            let mut target = crate::snapshot_timing::measure("attach", || Live::attach(pid))?;
                            let scratchpad = crate::snapshot_timing::measure("scratchpad", || target.prepare_scratch(None));
                            if !pause { target.resume_initial()?; }
                            let current = target.execution_state();
                            let released = state.borrow_mut().replace(Some(Target::Live(target)));
                            return Ok(json!({"pid":pid,"state":current,"attached":true,"reason":pause.then_some("attach"),"released":released,"scratchpad":scratchpad.is_ok(),
                                "scratchpad_error":scratchpad.err().map(|err|err.to_string())}));
                        }
                        let mut state = state.borrow_mut();
                        let Some(Target::Live(live)) = &mut state.target else { unreachable!() };
                        if pause { live.pause(None)?; } else { live.resume_attach_stops()?; }
                        Ok(json!({"pid":pid,"state":live.execution_state(),"attached":true,"released":[]}))
                    }
                    Command::ElfInfo(args) => Target::elf_info(state.borrow().target.as_ref(), &args),
                    Command::Core(_) => unreachable!(),
                    Command::SnapshotSymbols(id) => state.borrow_mut().target.as_mut().ok_or_else(no_target)?.snapshot_symbols(&id).map(snapshot_output),
                    Command::Snapshot(request) => {
                        let mut state = state.borrow_mut();
                        state.target.as_mut().ok_or_else(no_target)?.snapshot(request).map(snapshot_output)
                    }
                    Command::Input(handler, result) => {
                        let wait = state.borrow_mut().waiting.remove(&handler).ok_or_else(||error("input handler is not waiting"))?;
                        if let Some(mut timing) = wait.timing {timing.finish(if result.is_ok() {"input"} else {"interrupted"});}
                        deliver(&input, &handler, result)?;
                        Ok(json!({"handler":handler}))
                    }
                    Command::Script(_) => {
                        let checked = checked.expect("script check completed");
                        let check::Submission {id, src, mut response, generation, lookup_generation, globals, ..} = checked.script;
                        if generation != current_generation || lookup_generation != state.borrow().lookup_generation {
                            return Err(error("target changed while checking script"));
                        }
                        if globals != exports.declarations() {
                            return Err(error("script exports changed while checking script; retry with current declarations"));
                        }
                        let (mut diagnostics, compiled) = checked.compiled?;
                        let Some((js,declarations,map)) = compiled else {
                            state.borrow_mut().record_script_outcome(id, "check_failed");
                            response["script_id"] = json!(id);
                            response["status"] = json!("check_failed");
                            for row in &mut diagnostics {
                                if let Some(hint) = script_hint(&row.message) {
                                    row.message.push_str(hint);
                                }
                            }
                            let diagnostics = diagnostics.into_iter().map(|row| {
                                let source_line = row.range.as_ref()
                                    .filter(|_| row.file.as_deref() == Some("/aidbg/script.ts"))
                                    .and_then(|range| script_types::source_line(&src, u64::from(range.line)));
                                let mut diagnostic = json!(row);
                                if let Some(line) = source_line {
                                    diagnostic["source_line"] = json!(&line[..line.floor_char_boundary(512)]);
                                }
                                diagnostic
                            }).collect::<Vec<_>>();
                            response["diagnostics"] = json!(diagnostics);
                            return Ok(response);
                        };
                        let mut current = state.borrow_mut();
                        if current.source_maps.len()>=512 {current.source_maps.pop_first();}
                        current.source_maps.insert(id,source_map::SourceMap::parse(&map,src,_timing.as_ref().and_then(|t|t.request_id()))?);
                        drop(current);
                        let js = format!("const [console, fmt] = globalThis.__aidbgOutput({id}, {generation}, {text_output});\n{js}");
                        response["script_id"] = json!(id);
                        response["status"] = json!("accepted");
                        let core = {
                            let mut state = state.borrow_mut();
                            state.active_scripts.insert(id);
                            state.running.lock().unwrap().insert(id);
                            matches!(state.target, Some(Target::Core(_)))
                        };
                        if let Some(submitted) = submitted.take() {
                            let _ = submitted.send(response.clone());
                        }
                        execution.begin(core, "top_level");
                        let evaluated = crate::snapshot_timing::measure("script_execute", || Module::declare(ctx.clone(), format!("script-{id}.js"), js)
                            .and_then(|module| module.eval()).catch(&ctx));
                        if let Some(failure) = execution.failure() {
                            clear_exception(&ctx);
                            let mut state = state.borrow_mut();
                            state.active_scripts.remove(&id);
                            state.report_script_error(
                                Some(id), "script_error", "interrupted".into(), None,
                                Some(failure.diagnostic()),
                            );
                        } else {
                            match evaluated {
                                Ok((module, promise)) => {
                                    pending.push(Pending { id, generation, module, promise, declarations });
                                }
                                Err(err) => {
                                    let stack = exception_stack(&err);
                                    let message = exception_text(&ctx, err);
                                    let failure = heap::failure(&ctx, &message);
                                    let mut state = state.borrow_mut();
                                    state.active_scripts.remove(&id);
                                    state.report_script_error(Some(id), "script_error", message, stack, failure);
                                }
                            }
                        }
                        Ok(response)
                    }
                    Command::ScriptWait(id, _) => {
                        let state = state.borrow();
                        if state.script_waiting.contains(&id) {
                            return Err(error("script already has a completion waiter"));
                        }
                        let status = if let Some(status) = state.script_outcomes.get(&id) {
                            *status
                        } else if pending.iter().any(|script| script.id == id) {
                            if wait_ms == 0 { "wait_timeout" } else { "accepted" }
                        } else {
                            return Err(error("unknown or expired script ID"));
                        };
                        Ok(json!({"script_id":id,"status":status}))
                    }
                    Command::Processes(mut args) => {
                        if text_output { args.limit = Some(args.limit.unwrap_or(128).min(128)); }
                        processes(args, text_output)
                    },
                    Command::SyscallTable(id, name) => Ok(syscalls::query(id, name.as_deref())),
                    Command::SetForkPolicy(mode) => state.borrow_mut().operation("setForkPolicy", json!({"mode":mode})),
                    Command::Result(result) => result,
                }
            })();
            drop(submitted);
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            execution.begin(false, "callback");
            tick(&state, &dispatch, &input, &ctx)?;
            poll_output.call::<_, ()>(())?;
            fire_timers(&state,&fire_timer)?;
            pump(&ctx, &state, &publish, &mut exports, &mut pending, &execution)?;
            resolve_events(&state,&event_result)?;
            pump(&ctx, &state, &publish, &mut exports, &mut pending, &execution)?;
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            match result {
                Ok(response) if !reply.is_closed() && wait_ms > 0 && response["status"] == "accepted" => {
                    let id = response["script_id"].as_u64().unwrap();
                    state.borrow_mut().script_waiting.insert(id);
                    script_waits.insert(id, ScriptWait {
                        until: Instant::now() + Duration::from_millis(u64::from(wait_ms)),
                        response,
                        reply,
                        text_output,
                    });
                }
                result => state.borrow_mut().send_reply(reply, result, &pending, text_output),
            }
        }
        state.borrow_mut().replace(None);
        Ok(())
    });
    context.with(|ctx| {
        let _ = ctx.remove_userdata::<files::Jobs>();
    });
    result
}

fn snapshot_worker<'js>(
    ctx: &Ctx<'js>,
    state: Rc<RefCell<State>>,
) -> rquickjs::Result<Function<'js>> {
    Function::new(ctx.clone(), move |ctx: Ctx<'js>, id: String| {
        let state = state.borrow();
        let job = state
            .target
            .as_ref()
            .ok_or_else(no_target)
            .and_then(|t| t.resolve_in_background(&id))
            .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))?;
        files::submit_snapshot(&ctx, job)
    })
}

fn lookup_worker<'js>(
    ctx: &Ctx<'js>,
    state: Rc<RefCell<State>>,
) -> rquickjs::Result<Function<'js>> {
    Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, operation: String, input: String| {
            let request = match operation.as_str() {
                "source" => target::parse_address(&Value::String(input)).map(Lookup::SourceLine),
                "symbol" => Ok(Lookup::Symbol(input)),
                _ => Err(error("unknown debugger lookup")),
            };
            let state = state.borrow();
            let task = request
                .and_then(|request| {
                    state
                        .target
                        .as_ref()
                        .ok_or_else(no_target)?
                        .lookup_in_background(request)
                })
                .map_err(|err| Exception::throw_message(&ctx, &err.to_string()))?;
            let cancelled = state.cancelled.clone();
            files::submit_lookup(&ctx, move || {
                if cancelled.load(Ordering::Relaxed) {
                    return Err(error("debugger session ended"));
                }
                task()
            })
        },
    )
}

fn sync_generation(
    state: &RefCell<State>,
    input: &Function<'_>,
    reset: &Function<'_>,
    exports: &mut Exports,
    previous: &mut u64,
) -> Result<()> {
    let generation = state.borrow().generation;
    if generation == *previous {
        return Ok(());
    }
    *previous = generation;
    let handlers = std::mem::take(&mut state.borrow_mut().waiting);
    for (handler, _) in handlers {
        deliver(input, &handler, Err("target changed".into()))?;
    }
    reset.call::<_, ()>(())?;
    *exports = Exports::default();
    Ok(())
}

fn deliver(
    input: &Function<'_>,
    handler: &str,
    result: std::result::Result<String, String>,
) -> Result<()> {
    let (ok, data) = match result {
        Ok(data) => (true, data),
        Err(message) => (false, message),
    };
    input.call::<_, ()>((handler, ok, data))?;
    Ok(())
}

fn tick(
    state: &RefCell<State>,
    dispatch: &Function<'_>,
    input: &Function<'_>,
    ctx: &Ctx<'_>,
) -> Result<()> {
    let now = Instant::now();
    let expired: Vec<_> = state
        .borrow()
        .waiting
        .iter()
        .filter(|(_, wait)| now >= wait.deadline)
        .map(|(handler, _)| handler.clone())
        .collect();
    for handler in expired {
        if let Some(mut timing) = state
            .borrow_mut()
            .waiting
            .remove(&handler)
            .and_then(|w| w.timing)
        {
            timing.finish("timeout");
        }
        deliver(input, &handler, Err("input timed out".into()))?;
    }
    let events = {
        let mut state = state.borrow_mut();
        let locked = state.events.scheduler_locked();
        let State {
            target, signals, ..
        } = &mut *state;
        if let Some(Target::Live(live)) = target {
            let events = live.drain_io().and_then(|()| {
                let events = live.tick(signals, locked)?;
                if events.iter().any(|event| matches!(event, Event::Exit { process: true, .. })) {
                    live.drain_io()?;
                }
                Ok(events)
            });
            for branch in live.take_branches() {
                state.log(0, branch);
            }
            events
        } else {
            Ok(Vec::new())
        }
    };
    let rows = match events {
        Ok(rows) => rows,
        Err(err) => {
            let mut state = state.borrow_mut();
            state.replace(None);
            state.target_error = Some(err.to_string());
            return Ok(());
        }
    };
    let mut by_tid = BTreeMap::<i32, Vec<Value>>::new();
    {
        let mut state = state.borrow_mut();
        let active = match &state.target {
            Some(Target::Live(live)) => live.tids(),
            _ => Vec::new(),
        };
        state.events.resurrect(active);
        for event in rows {
            match event {
                Event::Fork {
                    parent,
                    old_threads,
                    tid,
                } => {
                    state.lookup_generation += 1;
                    state.events.follow_fork(old_threads);
                    state.dispatches.clear();
                    state.reported_signals.clear();
                    state.dropped_signals = 0;
                    let sequence = state.events.push(
                        json!({"kind":"fork","reason":"fork","parentPid":parent,"tid":tid,"paused":true}),
                        true,
                    );
                    if let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                }
                Event::Exec { tid, executable } => {
                    state.lookup_generation += 1;
                    let sequence = state.events.push(
                        json!({"kind":"exec","reason":"exec","tid":tid,"executable":executable,"paused":true}),
                        true,
                    );
                    if let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                }
                Event::Breakpoint {
                    tid,
                    id,
                    address,
                    watch,
                } => {
                    let mut row = json!({"kind":if watch.is_some() {"watchpoint"} else {"breakpoint"},
                        "reason":"breakpoint","tid":tid,"breakpointId":id,"address":crate::hex(address),"paused":true});
                    if let Some(watch) = watch {
                        row["length"] = json!(watch.length);
                        row["before"] = json!(watch.before.map(crate::hex));
                        row["after"] = json!(watch.after.map(crate::hex));
                        row["access"] = json!(watch.access);
                    }
                    row["sequence"] = json!(state.events.push(row.clone(), false));
                    by_tid.entry(tid).or_default().push(row);
                }
                Event::Syscall { tid, mut row } => {
                    row["sequence"] = json!(state.events.push(row.clone(), false));
                    by_tid.entry(tid).or_default().push(row);
                }
                Event::Signal {
                    tid,
                    number,
                    fault,
                    callback,
                } => {
                    let name = nix::sys::signal::Signal::try_from(number)
                        .map_or_else(|_| format!("SIG{number}"), |s| s.to_string());
                    let mut row = json!({"kind":"signal","reason":"signal","tid":tid,"signalNumber":number,"signalName":name,
                        "faultAddress":fault.map(crate::hex),"paused":true});
                    let sequence = state.events.push(row.clone(), !callback);
                    if !callback && let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                    row["sequence"] = json!(sequence);
                    if !callback
                        && let Some(Target::Live(live)) = &state.target
                        && let Some(text) = live.stop_summary(tid, &row)
                    {
                        state.log(0, json!({"kind":"stop_summary", "text":text, "sequence":sequence, "tid":tid}));
                    }
                    if state.reported_signals.len() >= events::QUEUE_LIMIT {
                        state.reported_signals.pop_front();
                        state.dropped_signals += 1;
                    }
                    state.reported_signals.push_back(row.clone());
                    if callback {
                        by_tid.entry(tid).or_default().push(row);
                    }
                }
                Event::Exit {
                    tid,
                    process,
                    result,
                } => {
                    let mut row = json!({"kind":"exit","stopReason":"exit","tid":tid,"scope":if process {"process"} else {"thread"}});
                    match result {
                        Some(crate::trace::LaunchExit::Code(code)) => {
                            row["reason"] = json!("code");
                            row["code"] = json!(code);
                        }
                        Some(crate::trace::LaunchExit::Signal(signal)) => {
                            row["reason"] = json!("signal");
                            row["signal"] = json!(signal);
                        }
                        None => {
                            row["reason"] = json!("unknown");
                        }
                    }
                    state.events.push(row, true);
                    if let Some(sequences) = state.dispatches.remove(&tid) {
                        for sequence in sequences {
                            state.events.complete(sequence, false, None);
                        }
                        state.events.trim_history();
                    }
                }
            }
        }
    }
    for (tid, rows) in by_tid {
        let sequences: Vec<_> = rows
            .iter()
            .map(|row| row["sequence"].as_u64().unwrap())
            .collect();
        let token = sequences[0];
        state.borrow_mut().dispatches.insert(tid, sequences);
        if let Err(err) = dispatch
            .call::<_, ()>((tid, token, json!(rows).to_string()))
            .catch(ctx)
        {
            let mut state = state.borrow_mut();
            state.log(0, json!({"kind":"callback_error","error":err.to_string()}));
            state.complete_callback(tid, token, None, None, &Value::Null);
        }
    }
    Ok(())
}

fn fire_timers(state: &RefCell<State>, fire: &Function<'_>) -> Result<()> {
    let expired = {
        let mut state = state.borrow_mut();
        let now = Instant::now();
        let mut expired = Vec::new();
        state.timers.retain(|&id, &mut deadline| {
            if deadline <= now {
                expired.push((deadline, id));
                false
            } else {
                true
            }
        });
        expired.sort_unstable();
        expired
    };
    for (_, id) in expired {
        fire.call::<_, ()>((id,))?;
    }
    Ok(())
}

fn resolve_events(state: &RefCell<State>, function: &Function<'_>) -> Result<()> {
    let results = {
        let mut state = state.borrow_mut();
        let State { events, target, .. } = &mut *state;
        events.poll(
            Instant::now(),
            |tid,sequence| matches!(target.as_ref(),Some(Target::Live(live)) if live.holds_stop(tid,sequence)),
        )
    };
    for (id, result) in results {
        function.call::<_, ()>((id, result.to_string()))?;
    }
    Ok(())
}

fn pump<'js>(
    ctx: &Ctx<'js>,
    state: &RefCell<State>,
    publish: &Function<'js>,
    exports: &mut Exports,
    pending: &mut Vec<Pending<'js>>,
    execution: &Execution,
) -> Result<()> {
    // Each promise continuation is a separate JS job. A long sequence of short
    // jobs must yield to MCP commands without consuming the next job's watchdog.
    let turn_end = Instant::now() + Duration::from_millis(20);
    let mut ran_jobs = false;
    let core = matches!(state.borrow().target, Some(Target::Core(_)));
    for _ in 0..256 {
        execution.begin(core, "continuation");
        if !ctx.execute_pending_job() {
            break;
        }
        ran_jobs = true;
        if let Some(failure) = execution.failure() {
            clear_exception(ctx);
            let id = failure.script_id.or_else(|| (pending.len() == 1).then(|| pending[0].id));
            let mut kind = "callback_error";
            if let Some(index) = pending.iter().position(|script| Some(script.id) == id) {
                pending.remove(index);
                kind = "script_error";
            }
            state.borrow_mut().report_script_error(
                id, kind, "interrupted".into(), None, Some(failure.diagnostic()),
            );
            break;
        }
        if Instant::now() >= turn_end {
            break;
        }
    }
    // Promise continuations can register an already-satisfied wait or leave
    // more jobs after the fairness budget. Give commands a turn before pumping again.
    if ran_jobs {
        state.borrow().wake.notify();
    }
    let generation = state.borrow().generation;
    pending.retain(|script| {
        let changed = script.generation != generation;
        let result = script.promise.result::<JsValue>();
        if changed && (state.borrow().target_change_script != Some(script.id) || result.is_none()) {
            let mut state = state.borrow_mut();
            state.record_script_outcome(script.id, "cancelled");
            state.log(script.id, json!({"kind":"script_cancelled"}));
            return false;
        }
        let Some(result) = result else {
            return true;
        };
        let result = match result.catch(ctx) {
            Ok(_) if changed => Ok(()),
            Ok(_) => (|| -> Result<()> {
                let namespace = script.module.namespace()?;
                let keys = namespace
                    .keys::<String>()
                    .collect::<rquickjs::Result<Vec<_>>>()?;
                exports.merge(script.id, keys.clone(), script.declarations.clone())?;
                publish.call::<_, ()>((namespace, json!(keys).to_string()))?;
                Ok(())
            })(),
            Err(err) => {
                let stack = exception_stack(&err);
                let message = exception_text(ctx, err);
                let detail = heap::failure(ctx, &message);
                state.borrow_mut().report_script_error(
                    Some(script.id), "script_error", message, stack, detail,
                );
                return false;
            }
        };
        match result {
            Ok(()) => state
                .borrow_mut()
                .log(script.id, json!({"kind":"script_complete"})),
            Err(err) => state.borrow_mut().report_error(
                Some(script.id),
                "script_error",
                err.to_string(),
                None,
            ),
        }
        false
    });
    state
        .borrow_mut()
        .active_scripts
        .retain(|id| pending.iter().any(|script| script.id == *id));
    Ok(())
}

fn script_hint(message: &str) -> Option<&'static str> {
    if message.contains("'frames' does not exist on type 'BreakpointHit'") {
        Some(
            " In the breakpoint callback, call hit.thread.backtrace() to read the stopped thread's frames.",
        )
    } else if message.contains("'resume' does not exist on type 'Debugger'") {
        Some(
            " Use dbg.resumeAll() to resume all threads, or await dbg.continueForStop(dbg.pid) to resume the main thread and await a stop.",
        )
    } else if message.contains("'error' does not exist on type 'Console'") {
        Some(
            " Use console.log(value) for script output. Throw new Error(message) to fail the script.",
        )
    } else if message.contains("Cannot find name 'process'") {
        Some(
            " aidbg scripts run in the debugger host. Use dbg.pid for the target PID, dbg.waitExit() to observe its exit, or dbg.kill() to terminate it.",
        )
    } else if message.contains("MemoryMapping") && message.contains("base") {
        Some(" Use mapping.start and mapping.end for this address range.")
    } else if message.contains("Thread")
        && ["step", "next", "resume"]
            .iter()
            .any(|name| message.contains(name))
    {
        Some(" Acquire a ControlledThread with const thread = await dbg.pauseThread(tid).")
    } else if message.contains("Cannot find name 'BreakpointHit'") {
        Some(
            " Use import type { BreakpointHit } from 'aidbg', or let the callback infer its parameter.",
        )
    } else if message.contains("possibly 'null'")
        || message.contains("possibly 'undefined'")
        || message.contains("Type 'undefined' is not assignable")
    {
        Some(" Narrow the optional value before accessing its fields, e.g. if (symbol) { ... }.")
    } else if message.contains("Cannot find name")
        || message.contains("does not exist on type 'typeof import")
    {
        Some(
            " To share a binding between scripts, export const name in its defining script and access $.name later.",
        )
    } else {
        None
    }
}

fn clear_exception(ctx: &Ctx<'_>) {
    if ctx.has_exception() {
        let _ = ctx.catch();
    }
}

fn exception_stack(error: &rquickjs::CaughtError<'_>) -> Option<String> {
    match error {
        rquickjs::CaughtError::Exception(exception) => exception.stack(),
        _ => None,
    }
}

fn exception_text<'js>(ctx: &Ctx<'js>, error: rquickjs::CaughtError<'js>) -> String {
    use rquickjs::{Coerced, FromJs};
    match error {
        rquickjs::CaughtError::Exception(exception) => {
            let name = exception
                .as_object()
                .get::<_, String>("name")
                .unwrap_or_else(|_| "Error".into());
            let mut message = exception.message().unwrap_or_default();
            if name == "TypeError"
                && message.to_lowercase().contains("bigint")
                && message.contains("JSON")
            {
                message.push_str(" Use dbg.stringify(value) to serialize debugger addresses, or console.log(value) to inspect them.");
            } else if name == "TypeError" && message == "not a function" {
                message.push_str(". Check the receiver in docs. Thread stepping requires await dbg.pauseThread(tid).");
            }
            if name == "Error" {
                message
            } else {
                format!("{name}: {message}")
            }
        }
        rquickjs::CaughtError::Value(value) => Coerced::<String>::from_js(ctx, value)
            .map(|value| value.0)
            .unwrap_or_else(|_| "script rejected".into()),
        other => other.to_string(),
    }
}

fn process_argv0(path: &std::path::Path) -> Option<String> {
    let cmdline = fs::File::open(path.join("cmdline")).ok()?;
    let mut bytes = Vec::new();
    BufReader::new(cmdline)
        .take(4096)
        .read_until(0, &mut bytes)
        .ok()?;
    if bytes.last() != Some(&0) {
        return None;
    }
    bytes.pop();
    (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn processes(args: crate::rpc::ProcessListRequest, text_output: bool) -> Result<Value> {
    let fields = if args.fields.is_empty() {
        vec![
            "pid",
            "ppid",
            "name",
            if args.threads { "tid" } else { "threads" },
        ]
    } else {
        args.fields.iter().map(String::as_str).collect()
    };
    if let Some(field) = fields.iter().find(|&&field| {
        !matches!(
            field,
            "pid" | "ppid" | "name" | "threads" | "tid" | "argv0" | "args"
        ) || (field == "tid" && !args.threads)
    }) {
        return Err(error(format!("invalid process list field {field:?}")));
    }
    if args.limit == Some(0) {
        return Err(error("process list limit must be positive"));
    }
    let pattern = args.pattern.as_deref().map(str::to_lowercase);
    let mut rows = Vec::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let path = entry.path();
        let Ok(status) = procfs::Status::read(&path) else {
            continue;
        };
        if procfs::is_kernel_thread(&path, &status) {
            continue;
        }
        let name = status.name().unwrap_or_default();
        let command_line: Vec<_> = if fields.contains(&"args") || pattern.is_some() {
            let cmdline = fs::read(path.join("cmdline")).unwrap_or_default();
            cmdline
                .strip_suffix(&[0])
                .unwrap_or(&cmdline)
                .split(|&byte| byte == 0)
                .filter(|arg| !arg.is_empty() || !cmdline.is_empty())
                .map(|arg| String::from_utf8_lossy(arg).into_owned())
                .collect()
        } else {
            Vec::new()
        };
        // Linux comm stores at most 15 bytes. Use a matching full argv[0] for
        // display only, while preserving comm in structured results.
        let use_display_name = text_output && fields.contains(&"name") && name.len() == 15;
        let argv0 = command_line
            .first()
            .filter(|value| !value.is_empty())
            .cloned()
            .or_else(|| {
                (use_display_name || fields.contains(&"argv0"))
                    .then(|| process_argv0(&path))
                    .flatten()
            });
        let display_name = argv0
            .as_deref()
            .and_then(|arg| arg.rsplit('/').next())
            .filter(|arg| {
                use_display_name && arg.len() > name.len()
                    && arg.starts_with(&name) && !arg.chars().any(char::is_control)
            })
            .unwrap_or(&name);
        if let Some(pattern) = &pattern
            && !pid.to_string().contains(pattern)
            && !name.to_lowercase().contains(pattern)
            && !command_line.join(" ").to_lowercase().contains(pattern)
        {
            continue;
        }
        let ppid = status
            .field("PPid")
            .and_then(|value| value.parse::<i32>().ok());
        let count = status
            .field("Threads")
            .and_then(|value| value.parse::<u32>().ok());
        let mut row = serde_json::Map::new();
        for field in &fields {
            let value = match *field {
                "pid" => json!(pid),
                "ppid" => json!(ppid),
                "name" => json!(display_name),
                "argv0" => json!(argv0),
                "threads" => json!(count),
                "args" => json!(command_line),
                _ => continue,
            };
            row.insert((*field).into(), value);
        }
        let row = Arc::new(row);
        if args.threads {
            let Ok(tasks) = fs::read_dir(path.join("task")) else {
                continue;
            };
            for task in tasks.flatten() {
                let Some(tid) = task
                    .file_name()
                    .to_str()
                    .and_then(|value| value.parse::<i32>().ok())
                else {
                    continue;
                };
                rows.push((pid, tid, row.clone()));
            }
        } else {
            rows.push((pid, pid, row));
        }
    }
    rows.sort_by_key(|(pid, tid, _)| (*pid, *tid));
    let offset = args.offset as usize;
    let limit = args.limit.map_or(usize::MAX, |limit| limit as usize);
    let next = offset.saturating_add(limit);
    let total = rows.len();
    let next_offset = (next < total).then_some(next);
    let items: Vec<_> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(_, tid, row)| {
            let mut row = (*row).clone();
            if fields.contains(&"tid") {
                row.insert("tid".into(), json!(tid));
            }
            row
        })
        .collect();
    Ok(json!({"items":items,"total":total,"offset":offset,"next_offset":next_offset}))
}
