pub use crate::wait::start_server_notifications;
mod c;
mod core_open;
mod events;
mod gdb;
mod state;
mod output;
mod reply;
mod disassembly_view;
mod worker;
use worker::run;
use output::QueuedOutput;
use crate::process_io;
use aidbg_engine::script::session::target;
use target::{Event, Live, Target};
use crate::script_source::{self, MAX_SOURCE_BYTES};
use crate::{Result, error, rpc::*};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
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
const MAX_QUEUED_COMMANDS: usize = 32;
pub type CheckObserver = Box<dyn FnOnce(ScriptAudit) + Send>;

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
    DecideSignal(SignalRequest),
    Run(RunProcessRequest),
    Attach(i32, Option<bool>),
    Status,
    Core(OpenCoreRequest),
    CRun(CRunRequest, Option<CheckObserver>),
    ScriptWait(WaitScriptRequest),
    ScriptCancel(u64),
    CClear,
    Snapshot(crate::rpc::SessionSnapshotRequest),
    SnapshotSymbols(String),
    Shell(Result<Value>),
    Result(Result<Value>),
}

use crate::wait::{Poller, Wake};

struct Message {
    call: Option<Arc<str>>,
    cancel: Arc<AtomicBool>,
    command: Command,
    reply: oneshot::Sender<ToolReply>,
}

type CommandQueue = Arc<Mutex<Option<VecDeque<Message>>>>;

type CancelFlags = Arc<Mutex<BTreeMap<u64, Arc<AtomicBool>>>>;
struct CommandReceiver(CommandQueue, CancelFlags);

impl CommandReceiver {
    fn pop(&self, opening: bool) -> Option<Message> {
        let mut guard = self.0.lock().unwrap();
        let queue = guard.as_mut()?;
        let index = queue.iter().position(|m| matches!(m.command, Command::ScriptCancel(_)))
            .or_else(|| if opening {
                queue.iter().position(|m| matches!(m.command, Command::Status | Command::ScriptWait(_)))
            } else { Some(0) })?;
        queue.remove(index)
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
    _cancel: CancelOnDrop,
    reply: oneshot::Receiver<ToolReply>,
}
impl Request {
    pub async fn receive(self) -> Result<ToolReply> { Ok(self.reply.await?) }
}

pub struct Worker {
    calling: Arc<AtomicBool>,
    heartbeat: Arc<Mutex<Instant>>,
    wake: Arc<Wake>,
    queue: CommandQueue,
    cancel_flags: CancelFlags,
    cancelled: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn calling(&self) -> bool { self.calling.load(Ordering::Acquire) }
    pub fn heartbeat(&self) { *self.heartbeat.lock().unwrap() = Instant::now(); }
    pub fn start(state_dir: PathBuf, session_id: String) -> Result<Self> {
        Self::start_with_audit(state_dir,session_id,Arc::default())
    }

    pub fn start_with_audit(state_dir:PathBuf, session_id:String, log:Arc<crate::audit::Log>) -> Result<Self> {
        let queue = Arc::new(Mutex::new(Some(VecDeque::new())));
        let cancel_flags = CancelFlags::default();
        let commands = CommandReceiver(queue.clone(), cancel_flags.clone());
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
        let heartbeat = Arc::new(Mutex::new(Instant::now()));
        let client = heartbeat.clone();
        let calling = Arc::new(AtomicBool::new(false));
        let worker_calling = calling.clone();
        let thread = thread::Builder::new()
            .name("aidbg-session".into())
            .spawn(move || {
                let _permit = permit;
                crate::audit::install(log);
                if let Err(err) = run(state_dir, session_id, commands, flag, worker_wake, client, worker_calling) {
                    eprintln!("aidbg session: {err}");
                }
            })?;
        Ok(Self {
            wake,
            queue,
            cancel_flags,
            cancelled,
            heartbeat, calling,
            thread: Some(thread),
        })
    }

    pub fn request(&self, command: Command) -> Result<Request> {
        self.request_traced(command,None)
    }
    pub fn request_traced(&self,command:Command,call:Option<Arc<str>>) -> Result<Request> {
        let cancel = Arc::new(AtomicBool::new(false));
        let (reply, receive) = oneshot::channel();
        {
            let mut queue = self.queue.lock().unwrap();
            let commands = queue
                .as_mut()
                .ok_or_else(|| error("debugger session has ended"))?;
            commands.retain(|m| !m.reply.is_closed() || matches!(m.command, Command::ScriptCancel(_)));
            let extra = match command {
                Command::ScriptCancel(_) => 8,
                Command::Status => 4,
                _ => 0,
            };
            if commands.len() >= MAX_QUEUED_COMMANDS + extra {
                return Err(error("debugger session queue is full"));
            }
            // Publish cancellation before the worker reaches its next
            // dispatch point, even if it is currently acquiring a stop.
            if let Command::ScriptCancel(id) = &command
                && let Some(flag) = self.cancel_flags.lock().unwrap().get(id)
            {
                flag.store(true, Ordering::Release);
            }
            commands.push_back(Message {
                call,
                cancel: cancel.clone(),
                command,
                reply,
            });
        }
        self.wake.notify();
        Ok(Request {
            _cancel: CancelOnDrop(cancel),
            reply: receive,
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

struct State {
    calling: Arc<AtomicBool>,
    heartbeat: Arc<Mutex<Instant>>,
    gdb_call: Option<gdb::PendingCall>,
    type_revision: u64,
    c_types: Arc<target::cdef::Namespace>,
    c: c::Session,
    cancel_flags: CancelFlags,
    shared: gdb::SharedDebugState,
    gdb: aidbg_gdb::GdbFrontend,
    wake: Arc<Wake>,
    session_id: String,
    target: Option<Target>,
    released_output: VecDeque<(i32, process_io::ProcessIo, Option<crate::trace::LaunchExit>)>,
    follow_fork: bool,
    generation: u64,
    lookup_generation: u64,
    cancelled: Arc<AtomicBool>,
    output: VecDeque<QueuedOutput>,
    output_size: usize,
    output_dropped: bool,
    script_outcomes: BTreeMap<u64, &'static str>,
    target_error: Option<String>,
    events: events::Queue,
    reported_signals: VecDeque<aidbg_model::session::StopEvent>,
    dropped_signals: u64,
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

impl State {
    fn target_mut(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }
    fn require_idle_call(&self) -> Result<()> {
        if self.calling.load(Ordering::Acquire) {return Err(error("C_BUSY: a target call has not returned"))}
        if let Some(Target::Live(live)) = &self.target { live.require_idle_call()?; }
        self.c.require_idle()
    }
}

#[test]
fn poisoned_receiver_closes_queue() {
    let q: CommandQueue = Arc::new(Mutex::new(Some(VecDeque::new())));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _receiver = CommandReceiver(q.clone(), CancelFlags::default());
        let _lock = q.lock().unwrap();
        panic!("worker failed");
    }));
    assert!(q.lock().unwrap_or_else(|e| e.into_inner()).is_none());
}
