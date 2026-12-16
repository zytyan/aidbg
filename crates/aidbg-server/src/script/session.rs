pub use crate::wait::start_server_notifications;
mod check;
mod feedback;
mod core_open;
mod events;
mod execution;
mod pause;
mod files;
mod gdb;
mod heap;
mod inspection;
mod memory;
mod native_value;
mod runtime;
mod serde_qjs;
use crate::process_io;
mod disassembly_view;
use aidbg_engine::script::session::syscalls;
use aidbg_engine::script::session::target;
mod source_map;
pub use check::Exchange;

use self::{
    execution::Execution,
    target::{Event, Live, Lookup, Target},
};
use crate::script_source::{self, MAX_SOURCE_BYTES};
use crate::{Result, error, procfs, regs, rpc::*};
use rquickjs::{
    CatchResultExt, Context, Ctx, Exception, Function, Module, Object, Promise, Runtime,
    Value as JsValue,
};
use serde_json::Value;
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
        Some(crate::trace::LaunchExit::Code(code)) => {
            output["exitCode"] = serde_json::Value::from(code)
        }
        Some(crate::trace::LaunchExit::Signal(signal)) => {
            output["exitSignal"] = serde_json::Value::from(signal)
        }
        None => {}
    }
}

pub enum Command {
    Gdb(GdbRequest),
    Run(RunProcessRequest),
    Attach(i32, Option<bool>),
    Status,
    Core(OpenCoreRequest),
    ElfInfo(crate::rpc::ElfInfoRequest),
    Script(RunScriptRequest, Option<Exchange>),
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
    call: Option<Arc<str>>,
    cancel: Arc<AtomicBool>,
    command: Command,
    reply: oneshot::Sender<ToolReply>,
    submitted: Option<oneshot::Sender<Value>>,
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
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
pub struct Request {
    holding: Arc<AtomicBool>,
    _cancel: CancelOnDrop,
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
            serde_json::to_value(ScriptId { script_id: id }).expect("serializable ScriptId")
        } else {
            return Ok(self.reply.await?);
        };
        if self.wait.is_zero() && self.submitted.is_some() {
            status = "accepted";
        }
        // A zero wait still collects the initial dispatch when the session
        // can respond. The bound keeps an uninterrupted JS turn from blocking
        // progress, including when it never reaches its first await.
        let wait = if self.wait.is_zero() {
            INITIAL_DISPATCH
        } else {
            self.wait
        };
        tokio::select! {
            biased;
            reply = &mut self.reply => Ok(reply?),
            _ = tokio::time::sleep(wait) => {
                // Don't return a synthetic timeout while a short callback still
                // owns target stops. An acknowledged input wait is explicit.
                while self.holding.load(Ordering::Acquire) {
                    tokio::select! {
                        reply = &mut self.reply => return Ok(reply?),
                        _ = tokio::time::sleep(Duration::from_millis(1)) => {}
                    }
                }
                // Close first, then collect any reply that won the race with
                // the timer. A successful send consumes the queued output.
                self.reply.close();
                if let Ok(reply) = self.reply.try_recv() { return Ok(reply); }
                let id = response["script_id"].as_u64().unwrap();
                response["status"] = serde_json::Value::from(status);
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
    holding: Arc<AtomicBool>,
    wake: Arc<Wake>,
    queue: CommandQueue,
    cancelled: Arc<AtomicBool>,
    running: Arc<Mutex<BTreeSet<u64>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(state_dir: PathBuf, session_id: String) -> Result<Self> {
        Self::start_with_audit(state_dir,session_id,Arc::default())
    }

    pub fn start_with_audit(state_dir:PathBuf, session_id:String, log:Arc<crate::audit::Log>) -> Result<Self> {
        let queue = Arc::new(Mutex::new(Some(VecDeque::new())));
        let commands = CommandReceiver(queue.clone());
        let cancelled = Arc::new(AtomicBool::new(false));
        static WORKERS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
            std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(32)));
        let permit = WORKERS
            .clone()
            .try_acquire_owned()
            .map_err(|_| error("session worker limit reached"))?;
        let wake = Wake::new()?;
        let worker_wake = wake.clone();
        let flag = cancelled.clone();
        let running = Arc::new(Mutex::new(BTreeSet::new()));
        let active = running.clone();
        let holding = Arc::new(AtomicBool::new(false));
        let worker_holding = holding.clone();
        let thread = thread::Builder::new()
            .name("aidbg-session".into())
            .spawn(move || {
                let _permit = permit;
                crate::audit::install(log);
                if let Err(err) = run(state_dir, session_id, commands, flag, worker_wake, active, worker_holding) {
                    eprintln!("aidbg session: {err}");
                }
            })?;
        Ok(Self {
            wake,
            queue,
            cancelled,
            running,
            holding,
            thread: Some(thread),
        })
    }

    pub fn request(&self, command: Command) -> Result<Request> {
        self.request_traced(command,None)
    }
    pub fn request_traced(&self,command:Command,call:Option<Arc<str>>) -> Result<Request> {
        let cancel = Arc::new(AtomicBool::new(false));
        let (reply, receive) = oneshot::channel();
        let (submitted, submission, running_wait, result_wait_ms) = match &command {
            Command::Script(request, _) if request.result_wait_ms <= 300_000 => {
                let (send, receive) = oneshot::channel();
                (Some(send), Some(receive), None, request.result_wait_ms)
            }
            Command::ScriptWait(id, result_wait_ms)
                if *result_wait_ms <= 300_000 && self.running.lock().unwrap().contains(id) =>
            {
                (None, None, Some(*id), *result_wait_ms)
            }
            _ => (None, None, None, 0),
        };
        {
            let mut queue = self.queue.lock().unwrap();
            let commands = queue
                .as_mut()
                .ok_or_else(|| error("debugger session has ended"))?;
            // A completion wait can expire while the session is still in a
            // synchronous JS turn. These abandoned requests must not use up
            // all queue slots before the worker can dispatch again.
            commands.retain(|message| !message.reply.is_closed());
            if commands.len() == MAX_QUEUED_COMMANDS {
                return Err(error("debugger session queue is full"));
            }
            commands.push_back(Message {
                call,
                cancel: cancel.clone(),
                command,
                reply,
                submitted,
            });
        }
        self.wake.notify();
        Ok(Request {
            holding: self.holding.clone(),
            _cancel: CancelOnDrop(cancel),
            reply: receive,
            submitted: submission,
            running_wait,
            wait: Duration::from_millis(u64::from(result_wait_ms)),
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
    execution: Rc<Execution>,
    pause: Option<pause::Pause>,
    next_pause: u64,
    shared: gdb::SharedDebugState,
    gdb: aidbg_gdb::GdbFrontend,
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
    reported_signals: VecDeque<aidbg_model::session::StopEvent>,
    dropped_signals: u64,
    started: Instant,
    source_maps: BTreeMap<u64, source_map::SourceMap>,
    feedback: feedback::Feedback,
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

fn no_target() -> Box<dyn std::error::Error + Send + Sync> {
    aidbg_model::ModelError::new(aidbg_model::ErrorKind::NoTarget,
        "No active target. After kill or detach the session has released the process. Check status, or select a target with run, attach or core_open.",
    ).into()
}

fn signal_number(signal: &host::Signal) -> Result<i32> {
    if let host::Signal::Number(n) = *signal
        && (1..=64).contains(&n)
    {
        return Ok(n);
    }
    if let host::Signal::Name(name) = signal {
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

mod worker;
use worker::*;
// Clear the raw context pointer outside Context::with (which locks the runtime).
struct InterruptGuard<'a>(&'a Runtime);
impl Drop for InterruptGuard<'_> {
    fn drop(&mut self) {
        self.0.set_interrupt_handler(None);
    }
}
struct JobsGuard<'js>(Ctx<'js>);
impl Drop for JobsGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.remove_userdata::<files::Jobs>();
    }
}

#[test]
fn poisoned_receiver_closes_queue() {
    let q: CommandQueue = Arc::new(Mutex::new(Some(VecDeque::new())));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _receiver = CommandReceiver(q.clone());
        let _lock = q.lock().unwrap();
        panic!("worker failed");
    }));
    assert!(q.lock().unwrap_or_else(|e| e.into_inner()).is_none());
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
        move |ctx: Ctx<'js>, request: serde_qjs::Js<Lookup>| {
            let request: Result<Lookup> = Ok(request.0);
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

mod dispatch;
use dispatch::*;
fn script_hint(message: &str) -> Option<&'static str> {
    if message.contains("'frames' does not exist on type 'BreakpointHit'") {
        Some(
            " In the breakpoint callback, call hit.thread.backtrace() to read the stopped thread's frames.",
        )
    } else if ["withPause", "withPauseThis", "withPauseAll", "withPauseSome", "pauseThread", "pauseAll", "resume", "resumeAll", "resumeThread"]
        .iter().any(|name| message.contains(&format!("'{name}' does not exist"))) {
        Some(" Use dbg.thread(tid).withPauseThis(fn), dbg.withPauseSome(tids, fn) or dbg.withPauseAll(fn). The callback releases its own pauses automatically.")
    } else if message.contains("'passToTarget'") && message.contains("SignalHit") {
        Some(" Register the action with hit.setDecisionForCallbackEnd(\"deliverAndResume\"), \"discardAndStayPaused\" or \"discardAndResume\". It takes effect after the callback returns.")
    } else if message.contains("'passToTarget'") && message.contains("Thread") {
        Some(" Inspect t.backtrace(8) first. Outside callbacks use t.deliverSignalAndResume(), t.discardSignalAndStayPaused() or t.discardSignalAndResume(). Delivery may terminate the target.")
    } else if message.contains("'tid'") && message.contains("Breakpoint") {
        Some(" Use bp.listMatchingThreadIdsNow() for the current scope, or hit.thread.tid for a hit.")
    } else if message.contains("'waitOutput'") && message.contains("Debugger") {
        Some(" Use await dbg.process.waitOutput({timeoutMs:1000}). Pass pid in the options for retained output.")
    } else if message.contains("'prepare'") && message.contains("Debugger") {
        Some(" Scratchpad is prepared by default. Use await dbg.preloadDwarf() for DWARF, or await dbg.prepareScratchPad() to explicitly enable scratchpad.")
    } else if message.contains("'ask'") && message.contains("Thread") {
        Some(" Return plain data and use await dbg.ask(data) outside the pause. Only withPauseThis allows dangerHoldThreadAndAsk, which keeps that thread paused while you think.")
    } else if message.contains("'nextCall'") && message.contains("Thread") {
        Some(" Use await t.runToCall() to stop on the call or await t.runToAndEnterCall() to enter it.")
    } else if message.contains("'nextBranch'") && message.contains("Thread") {
        Some(" Use await t.runToBranch(). The current PC counts if it matches.")
    } else if message.contains("'condition'") && message.contains("BreakpointOptions") {
        Some(" Filter inside the callback, e.g. hit => { if (hit.thread.tid !== dbg.pid) return; console.log(hit.thread.tid); }.")
    } else if message.contains("'hitCount' does not exist") && (message.contains("BreakpointHit") || message.contains("WatchpointHit") || message.contains("readonly tid: number")) {
        Some(" Declare let hits = 0 before installing the point and use ++hits after filtering in the callback. For dbg.traceHits(), use trace.hits.length.")
    } else if ["waitHits", "waitStops", "waitThreadStop", "continueForStop", "nextHit", "pause", "continue"]
        .iter().any(|name| message.contains(&format!("'{name}' does not exist"))) {
        Some(" Create const done = createCompletion() before installing the breakpoint. Read hit.thread and call done.complete() in the callback. Check await done.wait(1000) outside it.")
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
        && ["step", "next", "resume", "runToCall", "runToBranch", "runToAndEnterCall", "until", "finish"]
            .iter()
            .any(|name| message.contains(name))
    {
        Some(" Use await dbg.thread(tid).withPauseThis(t => t.stepi()) to enter a call, or t.nexti() to step over one machine instruction.")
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
                message.push_str(". Check the receiver in docs. Step inside dbg.thread(tid).withPauseThis(async t => { await t.stepi(); }).");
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

mod proc_list;
use proc_list::*;
#[test]
fn jobs_unwind_before_context() {
    let rt = Runtime::new().unwrap();
    let context = Context::full(&rt).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _interrupt = InterruptGuard(&rt);
        context.with(|ctx| {
            let _jobs = JobsGuard(ctx.clone());
            assert!(
                ctx.store_userdata(files::Jobs::new(Wake::new().unwrap()))
                    .is_ok()
            );
            let _ = files::submit_lookup_text(&ctx, || Ok("ok".into())).unwrap();
            panic!("simulate worker panic")
        })
    }));
    assert!(result.is_err());
    context.with(|ctx| assert!(ctx.userdata::<files::Jobs>().is_none()));
}

mod state;

mod host;

mod reply;

#[derive(serde::Serialize)]
struct ScriptId {
    script_id: u64,
}
