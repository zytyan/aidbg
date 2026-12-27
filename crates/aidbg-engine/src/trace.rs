use crate::procfs::{Status, start_ticks, task_ids, task_path};
use crate::{Result, error, modules, software_breakpoint as software};
use nix::errno::Errno;
use nix::libc;
use nix::sys::{
    ptrace,
    signal::Signal,
    uio,
    wait::{WaitPidFlag, WaitStatus},
};
use nix::unistd::Pid;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{IoSlice, IoSliceMut};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::thread::sleep;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub enum Stop {
    Interrupt,
    ExecBoundary,
    Syscall,
    Group(Signal),
    Delivery(Signal),
    UnnamedDelivery(i32),
    Event(i32),
    Breakpoint { slots: u64, address: Option<u64> },
    Software { address: u64 },
    Step,
}

impl Stop {
    fn audit(self,pid:Pid,tid:i32,identity:u64,state:&'static str) {
        crate::audit::record(|| {
            let (reason,detail)=match self {
                Self::Interrupt=>("interrupt",None),Self::ExecBoundary=>("exec",None),
                Self::Syscall=>("syscall",None),Self::Step=>("step",None),
                Self::Group(sig)=>("group_stop",Some(sig as u64)),
                Self::Delivery(sig)=>("signal",Some(sig as u64)),
                Self::UnnamedDelivery(sig)=>("signal",Some(sig as u64)),
                Self::Event(event)=>("ptrace_event",Some(event as u64)),
                Self::Breakpoint{address,..}=>("hardware",address),
                Self::Software{address}=>("software",Some(address)),
            };
            crate::audit::Event::Thread{pid:pid.as_raw(),tid,identity,state,reason,detail}
        });
    }
}

// TRAP_BRKPT can also be a real trap (e.g. ICEBP) or an exec boundary.
// Check the instruction ending at RIP only on this uncommon stop path.
#[cfg(target_arch = "x86_64")]
fn stepped_syscall(tid: i32) -> bool {
    let Ok(pc) = software::pc(tid) else { return false };
    let pid = Pid::from_raw(tid);
    [2u64, 8].into_iter().any(|distance| {
        pc.checked_sub(distance)
            .and_then(|at| ptrace::read(pid, at as ptrace::AddressType).ok())
            .is_some_and(|word| matches!((word >> ((distance - 2) * 8)) as u16, 0x050f | 0x80cd))
    })
}

/// A redirected call can survive a fork in both address spaces.
#[derive(Clone, Copy)]
pub(crate) struct SavedReturn {
    pub tid: i32,
    #[cfg(target_arch = "x86_64")]
    pub slot: u64,
    pub pad: u64,
    pub real: u64,
}

impl SavedReturn {
    pub fn disarm(self, tid: i32) -> Result<()> {
        let pid = Pid::from_raw(tid);
        // Publish the literal before replacing the trap. Ptrace writes also
        // synchronize the instruction cache of an executable mapping.
        #[cfg(target_arch = "aarch64")]
        let jump = 0xd65f_03c0_5800_005eu64; // ldr x30, .+8; ret
        #[cfg(target_arch = "x86_64")]
        let jump = 0x9090_0000_0002_25ffu64; // jmp qword ptr [rip+2]
        let at = self.pad as ptrace::AddressType;
        let dest = (self.pad + 8) as ptrace::AddressType;
        let instruction = ptrace::read(pid, at)? as u64;
        if instruction == jump && ptrace::read(pid, dest)? as u64 == self.real {
            return Ok(()); // A vfork child may share this page.
        }
        if instruction != software::TRAP as u64 {
            return Err(error("scratchpad return trap changed during next"));
        }
        ptrace::write(pid, dest, self.real as libc::c_long)?;
        ptrace::write(pid, at, jump as libc::c_long)?;
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub fn restore(self, tid: i32) -> Result<()> {
        let pid = Pid::from_raw(tid);
        let slot = self.slot as ptrace::AddressType;
        if ptrace::read(pid, slot)? as u64 == self.pad {
            ptrace::write(pid, slot, self.real as libc::c_long)?;
        }
        Ok(())
    }
}

/// Shared with captured stacks so deferred symbolization uses the same map.
#[derive(Clone, Default)]
pub(crate) struct ReturnSites(Option<std::sync::Arc<BTreeMap<u64, u64>>>);

impl ReturnSites {
    pub fn insert(&mut self, link: SavedReturn) {
        std::sync::Arc::make_mut(self.0.get_or_insert_with(Default::default))
            .insert(link.pad, link.real);
    }

    pub fn resolve(&self, pc: u64) -> u64 {
        self.0
            .as_ref()
            .and_then(|sites| sites.get(&pc))
            .copied()
            .unwrap_or(pc)
    }
}

fn next_thread_identity() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(crate) mod control;

pub struct Thread {
    pub(crate) control: control::Control,
    pub(crate) identity: u64,
    pub(crate) observation: (u64,Instant),
    pub before: Option<Status>,
    pub stop: Option<Stop>,
    pub(crate) requested: bool,
    pub newborn: bool,
    private_fork: bool,
    // A running thread can already have hit an instruction we just restored.
    // An interrupt may precede delivery of that trap even after a full freeze.
    removed: Vec<(u64, Rc<Patch>)>,
    stepping: bool,
}

#[derive(Serialize)]
pub struct CleanupThread {
    pub tid: i32,
    pub outcome: &'static str,
    pub group_stop_before_detach: bool,
    pub preserved_group_stop: bool,
    pub state_after_detach: Option<String>,
    pub forwarded_signal: Option<i32>,
    pub detail: Option<String>,
}

#[derive(Default, Serialize)]
pub struct Cleanup {
    pub threads: Vec<CleanupThread>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_restore_error: Option<String>,
}

impl Cleanup {
    pub fn ok(&self) -> bool {
        self.software_restore_error.is_none() && self.threads.iter().all(|t| t.outcome != "failed")
    }
}

pub struct Trace {
    // A single VM evaluation may yield to the session between two reads.
    // Invalidate its speculative data on debugger writes or resuming a task.
    pub(crate) memory_epoch: std::cell::Cell<u64>,
    pub stdio: Option<crate::process_io::ProcessIo>,
    pub stops: crate::wait::Stops,
    pub threads: BTreeMap<i32, Thread>,
    pub observed: BTreeMap<i32, Option<Status>>,
    pub started: Option<Instant>,
    pid: Pid,
    // One process handle per trace, including when following a fork.
    // Keep the original error so signal delivery never falls back to a numeric PID.
    pidfd: nix::Result<OwnedFd>,
    root: PathBuf,
    start_ticks: u64,
    monitored: bool,
    launched: bool,
    pub exit: Option<LaunchExit>,
    pub(crate) retired: Option<Vec<(i32, Option<LaunchExit>)>>,
    pub follow_fork: bool,
    follow_child: Option<i32>,
    pub(crate) syscall_all: bool,
    pub(crate) syscall_threads: std::collections::BTreeSet<i32>,
    patches: BTreeMap<u64, Patch>,
    pub(crate) return_sites: ReturnSites,
    pub(crate) redirected: Option<SavedReturn>,
    inherited_returns: BTreeMap<i32, SavedReturn>,
    pub(crate) call_return: Option<(i32,u64)>,
    fork_returns: BTreeMap<i32,u64>,
    pub foreign_software: bool,
    _same_thread: PhantomData<Rc<()>>,
}

#[derive(Clone, Copy)]
pub enum LaunchExit {
    Code(i32),
    Signal(i32),
}

enum Wait {
    Named(WaitStatus),
    Delivery(i32),
    Terminated(i32),
}

fn wait_for_task(tid: i32) -> nix::Result<Wait> {
    let flags = WaitPidFlag::__WALL | WaitPidFlag::WNOHANG;
    let pid = Pid::from_raw(tid);

    let mut raw = 0;
    if Errno::result(unsafe { libc::waitpid(tid, &mut raw, flags.bits()) })? == 0 {
        return Ok(Wait::Named(WaitStatus::StillAlive));
    }
    // Nix only represents standard signals. Pass real-time signals through.
    match WaitStatus::from_raw(pid, raw) {
        Err(Errno::EINVAL) if libc::WIFSTOPPED(raw) => Ok(Wait::Delivery(libc::WSTOPSIG(raw))),
        Err(Errno::EINVAL) if libc::WIFSIGNALED(raw) => Ok(Wait::Terminated(libc::WTERMSIG(raw))),
        result => result.map(Wait::Named),
    }
}

fn forward_signal(request: libc::c_uint, tid: i32, signal: i32) -> nix::Result<()> {
    Errno::result(unsafe { libc::ptrace(request as _, tid, 0_usize, signal as usize) }).map(|_| ())
}

fn fork_copies_vm(tid: i32) -> bool {
    let Ok(regs) = ptrace::getregs(Pid::from_raw(tid)) else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    let (syscall, argument) = (regs.orig_rax, regs.rdi);
    #[cfg(target_arch = "aarch64")]
    let (syscall, argument) = (regs.regs[8], regs.regs[0]);
    #[cfg(target_arch = "x86_64")]
    if syscall == libc::SYS_fork as u64 {
        return true;
    }
    let flags = match syscall as libc::c_long {
        libc::SYS_clone => Some(argument),
        libc::SYS_clone3 => read_process_word(tid, argument, 8).ok(),
        _ => None,
    };
    flags.is_some_and(|flags| flags & libc::CLONE_VM as u64 == 0)
}

struct Patch {
    original: u32,
    mapping: modules::CodeMapping,
}

impl Trace {
    pub fn new(pid: i32, root: &Path, start_ticks: u64) -> Result<Self> {
        let pidfd = match Errno::result(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }) {
            Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }),
            // Older kernels and sandboxes may not expose pidfd_open.
            Err(e @ (Errno::ENOSYS | Errno::EPERM | Errno::EACCES)) => Err(e),
            Err(e) => return Err(e.into()),
        };
        // Bind the descriptor to the instance observed before pidfd_open.
        if crate::procfs::start_ticks(root)? != start_ticks {
            return Err(error("target identity changed"));
        }
        Ok(Self {
            pidfd,
            stops: crate::wait::Stops::new()?,
            stdio: None,
            threads: BTreeMap::new(),
            observed: BTreeMap::new(),
            started: None,
            pid: Pid::from_raw(pid),
            root: root.to_path_buf(),
            start_ticks,
            monitored: false,
            launched: false,
            exit: None,
            retired: None,
            follow_fork: false,
            follow_child: None,
            syscall_all: false,
            syscall_threads: Default::default(),
            patches: BTreeMap::new(),
            return_sites: ReturnSites::default(),
            redirected: None,
            inherited_returns: BTreeMap::new(),
            call_return:None, fork_returns:BTreeMap::new(),
            foreign_software: false,
            memory_epoch: std::cell::Cell::new(0),
            _same_thread: PhantomData,
        })
    }

    pub(crate) fn pidfd(&self) -> nix::Result<&OwnedFd> {
        self.pidfd.as_ref().map_err(|e| *e)
    }

    pub(crate) fn verify_identity(&self) -> Result<()> {
        if let Ok(fd) = self.pidfd() {
            let mut event = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            loop {
                match Errno::result(unsafe { libc::poll(&mut event, 1, 0) }) {
                    Ok(0) => return Ok(()),
                    Ok(_) => break, // exited, reaped, or an unusable descriptor
                    Err(Errno::EINTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        } else if start_ticks(&self.root).ok() == Some(self.start_ticks) {
            return Ok(());
        }
        Err(error("target process no longer exists. Check status for the last exit, then run or attach to inspect a live target."))
    }

    // process_vm_readv takes a numeric PID. Validate AFTER the last transfer
    // and before exposing any bytes, even when a read returned only a prefix.
    fn finish_read<T>(&self, buf: &mut [u8], result: Result<T>) -> Result<T> {
        if let Err(e) = self.verify_identity() {
            buf.fill(0);
            return Err(e);
        }
        result
    }

    pub(crate) fn watch_output(&mut self, stdio: crate::process_io::ProcessIo) -> Result<()> {
        for fd in stdio.output_fds() {
            self.stops.poller.add(fd, 1)?;
        }
        self.stdio = Some(stdio);
        Ok(())
    }

    pub(crate) fn take_output(&mut self) -> Result<Option<crate::process_io::ProcessIo>> {
        if let Some(io) = &self.stdio {
            for fd in io.output_fds() {
                self.stops.poller.remove(fd)?;
            }
        }
        Ok(self.stdio.take())
    }

    pub(crate) fn wait_for_change(&mut self, deadline: Instant) -> Result<()> {
        // A stopped instruction can be a write to a full target pipe. Drain
        // it here too, while the owning worker is inside a synchronous step.
        if self.stops.poller.wait(Some(deadline))? == Some(1)
            && let Some(io) = &mut self.stdio
        {
            io.drain()?;
        }
        Ok(())
    }

    pub fn monitor(&mut self) {
        self.monitored = true;
    }

    pub(crate) fn seize_launched(&mut self, trace_exit: bool) -> Result<()> {
        ptrace::seize(
            self.pid,
            ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK
                | ptrace::Options::PTRACE_O_EXITKILL
                | if trace_exit {
                    ptrace::Options::PTRACE_O_TRACEEXIT
                } else {
                    ptrace::Options::empty()
                },
        )?;
        self.monitored = true;
        self.launched = true;
        self.threads.insert(
            self.pid.as_raw(),
            Thread {
                identity: next_thread_identity(),
                observation: (0,Instant::now()),
                control: Default::default(),
                before: Status::read(&self.root).ok(),
                stop: None,
                requested: false,
                newborn: false,
                private_fork: false,
                removed: Vec::new(),
                stepping: false,
            },
        );
        Ok(())
    }

    /// PTRACE_EVENT_EXEC precedes the kernel's syscall return-value writeback.
    /// Reach the exit stop before changing registers for scratchpad setup.
    pub(crate) fn finish_launch(&mut self, deadline: Instant) -> Result<()> {
        let tid = self.pid.as_raw();
        self.invalidate_reads();
        let Some(thread) = self.threads.get_mut(&tid) else {
            return Err(error("launch thread exited"));
        };
        if !matches!(thread.stop, Some(Stop::Event(libc::PTRACE_EVENT_EXEC))) {
            return Err(error("expected exec event during launch"));
        }
        let entry = software::pc(tid)?;
        ptrace::syscall(self.pid, None)?;
        Stop::Syscall.audit(self.pid,tid,thread.identity,"resumed");
        thread.stop = None;
        self.wait_for_stops(deadline)?;
        let Some(thread) = self.threads.get_mut(&tid) else {
            return Err(error("launch thread exited"));
        };
        if !matches!(thread.stop, Some(Stop::Syscall)) || software::pc(tid)? != entry {
            return Err(error("expected exec syscall exit at the entry point"));
        }
        thread.stop = Some(Stop::ExecBoundary);
        Stop::ExecBoundary.audit(self.pid,tid,thread.identity,"held");
        Ok(())
    }

    pub fn freeze(&mut self, deadline: Instant) -> Result<()> {
        self.freeze_checked(deadline, &|| Ok(()))
    }

    pub(crate) fn freeze_checked(
        &mut self,
        deadline: Instant,
        check: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        for _ in 0..8 {
            check()?;
            if Instant::now() >= deadline {
                return Err(error("thread freeze deadline"));
            }
            self.verify_identity()?;
            let ids = task_ids(&self.root)?;
            for tid in ids {
                check()?;
                if self.threads.contains_key(&tid) {
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err(error("thread freeze deadline"));
                }
                let task = task_path(&self.root, tid);
                let before = Status::read(&task).ok();
                self.observed.insert(tid, before);
                // Do not seize a recycled TID that no longer belongs to this process.
                if !task.is_dir() {
                    continue;
                }
                let options = if self.launched {
                    ptrace::Options::PTRACE_O_TRACESYSGOOD
                        | ptrace::Options::PTRACE_O_TRACEEXEC
                        | ptrace::Options::PTRACE_O_TRACECLONE
                        | ptrace::Options::PTRACE_O_TRACEFORK
                        | ptrace::Options::PTRACE_O_TRACEVFORK
                        | ptrace::Options::PTRACE_O_EXITKILL
                } else if self.monitored {
                    ptrace::Options::PTRACE_O_TRACECLONE
                        | ptrace::Options::PTRACE_O_TRACESYSGOOD
                        | ptrace::Options::PTRACE_O_TRACEEXEC
                        | ptrace::Options::PTRACE_O_TRACEFORK
                        | ptrace::Options::PTRACE_O_TRACEVFORK
                } else {
                    ptrace::Options::empty()
                };
                match ptrace::seize(Pid::from_raw(tid), options) {
                    Ok(()) => {
                        self.started.get_or_insert_with(Instant::now);
                        self.threads.insert(
                            tid,
                            Thread {
                                identity: next_thread_identity(),
                                observation: (0,Instant::now()),
                                control: Default::default(),
                                before: self.observed.remove(&tid).flatten(),
                                stop: None,
                                requested: false,
                                newborn: false,
                                private_fork: false,
                                removed: Vec::new(),
                                stepping: false,
                            },
                        );
                        if !task.is_dir() {
                            // Keep the task registered for cleanup, never inspect it.
                            return Err(error("task left the thread group during attach"));
                        }
                    }
                    Err(Errno::ESRCH) if !task.is_dir() => continue,
                    // A clone event may already have attached this thread.
                    Err(Errno::EPERM)
                        if self.monitored
                            && Status::read(&task).ok().is_some_and(|s| {
                                s.field("TracerPid").and_then(|t| t.parse::<i32>().ok())
                                    == Some(unsafe { libc::gettid() })
                            }) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(error(format!("PTRACE_SEIZE {tid}: {e}"))),
                }
            }
            self.request_stops()?;
            self.wait_for_stops_checked(deadline, check)?;
            let after = task_ids(&self.root)?;
            if !after.is_empty()
                && after.len() == self.threads.len()
                && after
                    .iter()
                    .all(|tid| self.threads.get(tid).is_some_and(|t| t.stop.is_some()))
            {
                self.verify_identity()?;
                return Ok(());
            }
        }
        Err(error("thread set did not stabilize"))
    }

    pub(crate) fn stop_thread(&mut self, tid: i32, deadline: Instant) -> Result<()> {
        self.stop_thread_checked(tid,deadline,&|| Ok(()))
    }

    pub(crate) fn stop_thread_checked(&mut self,tid:i32,deadline:Instant,check:&impl Fn()->Result<()>) -> Result<()> {
        check()?;
        if Instant::now()>=deadline {return Err(error("thread stop deadline"));}
        let thread = self
            .threads
            .get_mut(&tid)
            .ok_or_else(|| error("thread no longer exists"))?;
        if thread.stop.is_none() && !thread.requested && !thread.newborn {
            ptrace::interrupt(Pid::from_raw(tid))?;
            Stop::Interrupt.audit(self.pid,tid,thread.identity,"requested");
            thread.requested = true;
        }
        loop {
            check()?;
            self.poll()?;
            self.detach_foreign_children()?;
            match self.threads.get(&tid) {
                Some(thread) if thread.stop.is_some() => return Ok(()),
                None => return Err(error("thread no longer exists")),
                _ if Instant::now() >= deadline => {
                    return Err(error("timed out waiting for thread"));
                }
                _ => self.wait_for_change(deadline.min(Instant::now()+Duration::from_millis(5)))?,
            }
        }
    }

    fn request_stops(&mut self) -> Result<()> {
        self.request_stops_in(i32::MIN, i32::MAX)
    }

    pub(crate) fn request_stops_in(&mut self, first: i32, last: i32) -> Result<()> {
        let mut failure = None;
        for (&tid, thread) in self.threads.range_mut(first..=last) {
            if thread.stop.is_some() || thread.requested || thread.newborn {
                continue;
            }
            match ptrace::interrupt(Pid::from_raw(tid)) {
                Ok(()) | Err(Errno::ESRCH) => {
                    Stop::Interrupt.audit(self.pid,tid,thread.identity,"requested");
                    thread.requested = true;
                }
                Err(e) => {
                    failure.get_or_insert_with(|| error(format!("PTRACE_INTERRUPT {tid}: {e}")));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn wait_for_stops(&mut self, deadline: Instant) -> Result<()> {
        self.wait_for_stops_checked(deadline, &|| Ok(()))
    }

    fn wait_for_stops_checked(
        &mut self,
        deadline: Instant,
        check: &impl Fn() -> Result<()>,
    ) -> Result<()> {
        loop {
            check()?;
            self.poll()?;
            self.detach_foreign_children()?;
            let pending = self.threads.values().any(|thread| thread.stop.is_none());
            if !pending {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(error("timed out waiting for ptrace stop"));
            }
            // Cancellation can arrive on the command queue without a stop.
            self.wait_for_change(deadline.min(Instant::now()+Duration::from_millis(5)))?;
        }
    }

    // Contiguous slice of the original TID order. A full waitpid scan for
    // every batch would make programming a large thread group quadratic.
    pub(crate) fn stop_batch(&mut self, first: i32, last: i32, deadline: Instant) -> Result<()> {
        self.request_stops_in(first,last)?;
        let result = (|| loop {
            self.poll_range(first,last)?;
            if self.threads.range(first..=last).all(|(_,t)| t.stop.is_some()) {
                return Ok(());
            }
            if Instant::now() >= deadline { return Err(error("thread batch stop timed out")); }
            self.wait_for_change(deadline)?;
        })();
        // poll_range clears the shared wakeup. A stop outside this batch
        // must still be collected by the next full event-loop poll.
        self.stops.wake.notify();
        result
    }

    pub fn poll(&mut self) -> Result<()> {
        self.poll_range(i32::MIN,i32::MAX)
    }

    fn poll_range(&mut self, first: i32, last: i32) -> Result<()> {
        self.stops.wake.clear()?;
        let mut children = Vec::new();
        let mut exited = Vec::new();
        let mut failure = None;
        // All peers here share one address space. Several pending traps can
        // refer to the very same restoration. Recheck the instruction per
        // thread, but only validate that mapping once per poll.
        let mut verified: Option<Rc<Patch>>=None;
        for (&tid, thread) in self.threads.range_mut(first..=last) {
            if thread.stop.is_some() && self.retired.is_none() {
                continue;
            }
            let status = loop {
                match wait_for_task(tid) {
                    Err(Errno::EINTR) => continue,
                    status => break status,
                }
            };
            // SIGKILL can retire a task even while it is held in a ptrace stop.
            if matches!(status, Ok(Wait::Named(WaitStatus::StillAlive))) {
                continue;
            }
            static NEXT_STOP:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
            if status.is_ok() {
                thread.observation=(NEXT_STOP.fetch_add(1,std::sync::atomic::Ordering::Relaxed),Instant::now());
            }
            let mut delayed_site=None;
            thread.stop = match status {
                Ok(Wait::Named(WaitStatus::PtraceSyscall(_))) => Some(Stop::Syscall),
                Ok(Wait::Named(WaitStatus::PtraceEvent(_, sig, libc::PTRACE_EVENT_STOP))) => Some(
                    if sig == Signal::SIGTRAP || (self.launched && thread.newborn) {
                        Stop::Interrupt
                    } else {
                        Stop::Group(sig)
                    },
                ),
                Ok(Wait::Named(WaitStatus::PtraceEvent(_, _, event))) => {
                    if matches!(
                        event,
                        libc::PTRACE_EVENT_CLONE
                            | libc::PTRACE_EVENT_FORK
                            | libc::PTRACE_EVENT_VFORK
                    ) {
                        match ptrace::getevent(Pid::from_raw(tid)) {
                            Ok(child) => {
                                let private_fork =
                                    event == libc::PTRACE_EVENT_FORK && fork_copies_vm(tid);
                                children.push((child as i32, private_fork, std::mem::take(&mut thread.removed)));
                                if let Some(link) = self.redirected
                                    && (private_fork
                                        || (link.tid == tid && event != libc::PTRACE_EVENT_CLONE))
                                {
                                    self.inherited_returns.insert(child as i32, link);
                                }
                                if private_fork && let Some((owner,pad))=self.call_return && owner==tid {
                                    self.fork_returns.insert(child as i32,pad);
                                }
                                if self.follow_fork && private_fork {
                                    self.follow_child.get_or_insert(child as i32);
                                }
                            }
                            Err(e) => {
                                failure.get_or_insert_with(|| error(e.to_string()));
                            }
                        }
                    }
                    Some(Stop::Event(event))
                }
                Ok(Wait::Named(WaitStatus::Stopped(_, Signal::SIGTRAP)))
                    if self.monitored || thread.stepping =>
                {
                    let info = ptrace::getsiginfo(Pid::from_raw(tid)).ok();
                    let code = info.as_ref().map(|info| info.si_code);
                    match code {
                        Some(libc::TRAP_TRACE) if thread.stepping && !self.monitored => {
                            Some(Stop::Step)
                        }
                        Some(libc::TRAP_TRACE | libc::TRAP_HWBKPT)
                            if thread.stepping || code == Some(libc::TRAP_HWBKPT) =>
                        {
                            match crate::breakpoint::triggered(tid) {
                                Ok(0)
                                    if thread.stepping
                                        && (cfg!(target_arch = "x86_64")
                                            || code == Some(libc::TRAP_TRACE)) =>
                                {
                                    Some(Stop::Step)
                                }
                                Ok(slots) => Some(Stop::Breakpoint {
                                    slots,
                                    address: info
                                        .as_ref()
                                        .map(|info| unsafe { info.si_addr() } as u64),
                                }),
                                Err(e) => {
                                    failure.get_or_insert(e);
                                    Some(Stop::Breakpoint {
                                        slots: 0,
                                        address: None,
                                    })
                                }
                            }
                        }
                        // Linux x86 reports TRAP_BRKPT for a single-stepped
                        // syscall. INT3 reports SI_KERNEL. Never consume a
                        // user-generated SIGTRAP or a trap outside this step.
                        #[cfg(target_arch = "x86_64")]
                        Some(libc::TRAP_BRKPT) if thread.stepping
                            && stepped_syscall(tid) => {
                            Some(Stop::Step)
                        }
                        Some(libc::SI_KERNEL | libc::TRAP_BRKPT) => {
                            let address = software::trap_address(tid);
                            if let Some(address) = address && (self.patches.contains_key(&address)
                                || self.redirected.is_some_and(|r| r.tid == tid && r.pad == address)) {
                                Some(Stop::Software { address })
                            } else if let Some(address) = address
                                && let Some((_,patch)) = thread.removed.iter().find(|(pc,_)|*pc==address)
                                && software::read_instruction(tid,address).ok()==Some(patch.original)
                                && (verified.as_ref().is_some_and(|p|Rc::ptr_eq(p,patch))
                                    || modules::return_mapping(&self.root,address).ok().flatten().as_ref()==Some(&patch.mapping))
                            {
                                verified=Some(patch.clone());
                                // Linux x86 reports RIP *after* int3. Retry the original
                                // instruction without dispatching a deleted breakpoint.
                                if let Err(e)=software::set_pc(tid,address) {
                                    failure.get_or_insert(e);
                                    Some(Stop::Software {address})
                                } else {
                                    delayed_site=Some(address);
                                    Some(Stop::Interrupt)
                                }
                            } else {
                                Some(Stop::Delivery(Signal::SIGTRAP))
                            }
                        }
                        _ => Some(Stop::Delivery(Signal::SIGTRAP)),
                    }
                }
                Ok(Wait::Named(WaitStatus::Stopped(_, sig))) => Some(Stop::Delivery(sig)),
                Ok(Wait::Delivery(sig)) => Some(Stop::UnnamedDelivery(sig)),
                Ok(
                    status @ (Wait::Named(WaitStatus::Exited(..) | WaitStatus::Signaled(..))
                    | Wait::Terminated(_)),
                ) => {
                    let outcome = match status {
                        Wait::Named(WaitStatus::Exited(_, code)) => LaunchExit::Code(code),
                        Wait::Named(WaitStatus::Signaled(_, signal, _)) => {
                            LaunchExit::Signal(signal as i32)
                        }
                        Wait::Terminated(signal) => LaunchExit::Signal(signal),
                        _ => unreachable!(),
                    };
                    crate::audit::record(|| {
                        let (reason,code)=match outcome {LaunchExit::Signal(n)=>("signal",n), LaunchExit::Code(n)=>("code",n)};
                        crate::audit::Event::Thread{pid:self.pid.as_raw(),tid,identity:thread.identity,state:"exited",reason,detail:Some(code as u64)}
                    });
                    if (self.launched || self.retired.is_some()) && tid == self.pid.as_raw() {
                        self.exit = Some(outcome);
                    }
                    if let Some(retired) = &mut self.retired {
                        retired.push((tid, Some(outcome)));
                    }
                    exited.push(tid);
                    None
                }
                Err(Errno::ECHILD | Errno::ESRCH) if !task_path(&self.root, tid).is_dir() => {
                    if let Some(retired) = &mut self.retired {
                        retired.push((tid, None));
                    }
                    exited.push(tid);
                    None
                }
                Ok(_) => None,
                Err(e) => {
                    failure.get_or_insert_with(|| error(format!("waitpid {tid}: {e}")));
                    None
                }
            };
            if let Some(stop)=thread.stop {
                if !thread.newborn && !thread.removed.is_empty() {
                    // PTRACE_INTERRUPT can win the wait race with a synchronous
                    // SIGTRAP. Only a matching PC can still report that trap.
                    if matches!(stop, Stop::Interrupt) && delayed_site.is_none() {
                        let pc = software::trap_address(tid);
                        thread.removed.retain(|(address, _)| Some(*address) == pc);
                    } else {
                        thread.removed.clear();
                    }
                }
                if let Some(address)=delayed_site {
                    crate::audit::record(||crate::audit::Event::Thread {
                        pid:self.pid.as_raw(),tid,identity:thread.identity,state:"stopped",
                        reason:"removed_breakpoint",detail:Some(address),
                    });
                } else {
                    stop.audit(self.pid,tid,thread.identity,"stopped");
                }
                thread.requested = false;
                thread.stepping = false;
            }
        }
        for tid in exited {
            if self.follow_child == Some(tid) {
                self.follow_child = None;
            }
            if let Some(t) = self.threads.remove(&tid)
                && !self.monitored
            {
                self.observed.insert(tid, t.before);
            }
        }
        if !children.is_empty() {
            self.stops.wake.notify();
        }
        for (tid, private_fork, removed) in children {
            self.threads.entry(tid).or_insert_with(|| Thread {
                identity: next_thread_identity(),
                observation: (0,Instant::now()),
                control: Default::default(),
                before: Status::read(&task_path(&self.root, tid)).ok(),
                stop: None,
                requested: false,
                newborn: true,
                private_fork,
                removed,
                stepping: false,
            });
        }
        // The child of fork() has no debugger caller. Only in its private
        // copy, make a return from the injected outermost function behave
        // like returning from main. exec/_exit paths never reach this pad.
        self.fork_returns.retain(|tid,pad|{
            let Some(t)=self.threads.get(tid) else {return false};
            if t.stop.is_none(){return true}
            #[cfg(target_arch="x86_64")]
            let finish = u64::from_le_bytes([0x89,0xc7,0x6a,60,0x58,0x0f,0x05,0x90]); // mov edi,eax; push SYS_exit; pop rax; syscall
            #[cfg(target_arch="aarch64")]
            let finish = 0xd4000001_d2800ba8u64; // mov x8,#SYS_exit; svc #0 (status in x0)
            if let Err(e)=ptrace::write(Pid::from_raw(*tid),*pad as ptrace::AddressType,finish as libc::c_long) {
                failure.get_or_insert(e.into());
                return true;
            }
            false
        });
        if !self.inherited_returns.is_empty() {
            // A newborn may reach its first stop after the parent link was
            // restored. Complete its repair before detach or fork handover.
            self.inherited_returns.retain(|tid, link| {
                let Some(t) = self.threads.get(tid) else {
                    return false;
                };
                if t.stop.is_none() {
                    return true;
                }
                if let Err(err) = link.disarm(*tid) {
                    failure.get_or_insert(err);
                    return true;
                }
                false
            });
        }
        if let Some(e) = failure {
            return Err(e);
        }
        Ok(())
    }

    fn invalidate_reads(&self) {
        self.memory_epoch.set(self.memory_epoch.get().wrapping_add(1));
    }

    pub fn resume(&mut self, tid: i32) -> Result<()> {
        self.invalidate_reads();
        let thread = self.threads.get_mut(&tid).expect("known thread");
        let stop = thread.stop.expect("stopped thread");
        let pid = Pid::from_raw(tid);
        let syscall = self.syscall_all || self.syscall_threads.contains(&tid);
        let resume = |signal| {
            if syscall {
                ptrace::syscall(pid, signal)
            } else {
                ptrace::cont(pid, signal)
            }
        };
        let result = match stop {
            Stop::Group(_) => {
                Errno::result(unsafe { libc::ptrace(libc::PTRACE_LISTEN, tid, 0_usize, 0_usize) })
                    .map(|_| ())
            }
            Stop::Delivery(signal) => resume(Some(signal)),
            Stop::UnnamedDelivery(signal) => forward_signal(
                if syscall {
                    libc::PTRACE_SYSCALL
                } else {
                    libc::PTRACE_CONT
                } as _,
                tid,
                signal,
            ),
            _ => resume(None),
        };
        stop.audit(self.pid,tid,thread.identity,match result {
            Ok(()) if matches!(stop,Stop::Group(_))=>"listening",
            Ok(())=>"resumed", Err(Errno::ESRCH)=>"vanished", Err(_)=>"resume_failed",
        });
        match result {
            Ok(()) => {
                thread.stop = None;
                if thread.newborn { thread.removed.clear(); }
                thread.newborn = false;
                Ok(())
            }
            Err(Errno::ESRCH) => {
                // An exiting task can remain visible in procfs until reaped.
                thread.stop = None;
                thread.newborn = false;
                Ok(())
            }
            Err(e) => Err(error(format!("resume {tid}: {e}"))),
        }
    }

    pub fn detach_foreign_children(&mut self) -> Result<()> {
        let mut foreign = Vec::new();
        for (&tid, thread) in &self.threads {
            if self.follow_child != Some(tid)
                && thread.newborn
                && thread.stop.is_some()
                && !task_path(&self.root, tid).is_dir()
            {
                if !self.patches.is_empty() || !thread.removed.is_empty() {
                    // A fork can inherit patched bytes. vfork or a foreign
                    // CLONE_VM task can also share the parent's address space.
                    self.foreign_software |= !thread.private_fork && !self.patches.is_empty();
                    self.restore_bytes(tid, Path::new(&format!("/proc/{tid}")))?;
                }
                match ptrace::detach(Pid::from_raw(tid), None) {
                    Ok(()) | Err(Errno::ESRCH) => foreign.push(tid),
                    Err(e) => return Err(error(format!("detach cloned process {tid}: {e}"))),
                }
            }
        }
        for tid in foreign {
            self.threads.remove(&tid);
        }
        Ok(())
    }

    pub(crate) fn awaiting_fork(&self) -> bool {
        self.follow_child.is_some()
    }

    pub(crate) fn take_fork_child(&mut self) -> Result<Option<(i32, u64, PathBuf, Self)>> {
        let Some(pid) = self.follow_child else {
            return Ok(None);
        };
        if self
            .threads
            .get(&pid)
            .is_none_or(|thread| thread.stop.is_none())
        {
            return Ok(None);
        }
        let root = PathBuf::from(format!("/proc/{pid}"));
        let start = start_ticks(&root)?;
        self.restore_bytes(pid, &root)?;
        crate::breakpoint::disarm(pid)?;
        ptrace::setoptions(
            Pid::from_raw(pid),
            ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK,
        )?;
        let mut child = Self::new(pid, &root, start)?;
        child.return_sites = self.return_sites.clone();
        let mut thread = self.threads.remove(&pid).unwrap();
        thread.stop = Some(Stop::Interrupt);
        thread.newborn = false;
        self.follow_child = None;
        child.monitor();
        child.follow_fork = self.follow_fork;
        child.threads.insert(pid, thread);
        Ok(Some((pid, start, root, child)))
    }

    fn stopped_tid(&self) -> Result<i32> {
        self.threads
            .iter()
            .find_map(|(&tid, thread)| {
                (thread.stop.is_some() && task_path(&self.root, tid).is_dir()).then_some(tid)
            })
            .ok_or_else(|| error("no stopped thread for software breakpoint"))
    }

    pub(crate) fn clear_patches(&mut self) {
        self.patches.clear();
        for thread in self.threads.values_mut() { thread.removed.clear(); }
        self.foreign_software = false;
    }

    pub(crate) fn has_patch(&self, address:u64) -> bool { self.patches.contains_key(&address) }

    pub fn patch(&mut self, address: u64) -> Result<()> {
        let mapping = modules::private_code_mapping(&self.root, address, true)?
            .ok_or_else(|| error("software breakpoints require a private executable mapping"))?;
        self.install_trap(address, mapping)
    }

    pub(crate) fn patch_return(&mut self, address: u64) -> Result<bool> {
        if self.patches.contains_key(&address) || self.foreign_software {
            return Ok(false);
        }
        let Some(mapping) = modules::return_mapping(&self.root, address)? else {
            return Ok(false);
        };
        // An existing trap or unwritable instruction is not ours to replace.
        Ok(self.install_trap(address, mapping).is_ok())
    }

    fn install_trap(&mut self, address: u64, mapping: modules::CodeMapping) -> Result<()> {
        let tid = self.stopped_tid()?;
        let original = software::read_instruction(tid, address)?;
        if original == software::TRAP {
            return Err(error(
                "software breakpoint address already contains the trap instruction",
            ));
        }
        software::write_instruction(tid, address, software::TRAP)?;
        self.patches.insert(address, Patch { original, mapping });
        Ok(())
    }

    // Like GDB non-stop removal, keep enough information to recognize late
    // breakpoint events. Use a wait boundary per thread, not a time heuristic.
    // Installation still freezes all peers, so a site cannot be reused before
    // the old traps have been drained. Only modify stable private text here.
    pub(crate) fn remove_stopped_site(&mut self, address:u64)->Result<bool> {
        if !cfg!(target_arch="x86_64") || self.foreign_software || self.follow_child.is_some()
            || self.exec_observed() || self.threads.values().any(|t|t.newborn || t.removed.len()>=64)
        { return Ok(false) }
        let Some((&tid,_))=self.threads.iter().find(|(_,t)|matches!(t.stop,
            Some(Stop::Software{address:pc}) if pc==address)) else {return Ok(false)};
        let Some(patch)=self.patches.get(&address) else {return Ok(false)};
        if modules::return_mapping(&self.root,address)?.as_ref()!=Some(&patch.mapping)
            || software::read_instruction(tid,address)?!=software::TRAP {return Ok(false)}
        for (&id,t) in &self.threads {
            if matches!(t.stop,Some(Stop::Software{address:pc}) if pc==address) {
                software::set_pc(id,address)?;
            }
        }
        software::write_instruction(tid,address,patch.original)?;
        self.retire_patch(address);
        Ok(true)
    }

    fn retire_patch(&mut self, address: u64) {
        let patch = Rc::new(self.patches.remove(&address).unwrap());
        for (&tid, t) in &mut self.threads {
            // An interrupt stop does not prove that the instruction has not
            // trapped. Do not rewind until siginfo, bytes and mapping agree.
            if t.stop.is_none() || (matches!(t.stop, Some(Stop::Interrupt))
                && !t.newborn && software::trap_address(tid) == Some(address)) {
                t.removed.push((address,patch.clone()));
            } else if matches!(t.stop,Some(Stop::Software{address:pc}) if pc==address) {
                t.stop=Some(Stop::Interrupt);
            }
        }
    }

    pub fn unpatch(&mut self, address: u64) -> Result<()> {
        let tid = self.stopped_tid()?;
        self.restore_byte(tid, address, &self.patches[&address], &self.root)?;
        self.retire_patch(address);
        Ok(())
    }

    pub(crate) fn remove_return_trap(&mut self, address: u64, deadline: Instant) -> Result<()> {
        // A newborn may inherit the patch. Finish detaching foreign children
        // while the original bytes are still registered.
        if self.threads.values().any(|t| t.newborn) {
            self.wait_for_stops(deadline)?;
        }
        if let Some(child) = self.follow_child {
            let root = PathBuf::from(format!("/proc/{child}"));
            self.restore_byte(child, address, &self.patches[&address], &root)?;
        }
        if self.threads.is_empty() || self.exec_observed() {
            self.patches.remove(&address);
            return Ok(());
        }
        self.unpatch(address)
    }

    fn restore_byte(&self, tid: i32, address: u64, patch: &Patch, root: &Path) -> Result<()> {
        if modules::private_code_mapping(root, address, false)?.as_ref() == Some(&patch.mapping)
            && software::read_instruction(tid, address)? == software::TRAP
        {
            software::write_instruction(tid, address, patch.original)?;
        }
        Ok(())
    }

    fn restore_bytes(&self, tid: i32, root: &Path) -> Result<()> {
        let mut failure = None;
        // A concurrent fork can have copied the trap before the parent's
        // write. Repair its private copy before detach or follow-fork.
        if let Some(child)=self.threads.get(&tid).filter(|t|t.newborn) {
            for (address,patch) in &child.removed {
                self.restore_byte(tid,*address,patch,root)?;
            }
        }
        for (&address, patch) in &self.patches {
            if let Err(e) = self.restore_byte(tid, address, patch, root) {
                failure.get_or_insert(e);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub fn rewind_software_stops(&self) -> Result<()> {
        for (&tid, t) in &self.threads {
            if let Some(Stop::Software { address, .. }) = t.stop {
                software::set_pc(tid, address)?;
            }
        }
        Ok(())
    }

    pub fn step_software(&mut self, tid: i32, address: u64, deadline: Instant) -> Result<bool> {
        let patch = self
            .patches
            .get(&address)
            .ok_or_else(|| error("software breakpoint no longer exists"))?;
        self.restore_byte(tid, address, patch, &self.root)?;
        let result = (|| {
            software::set_pc(tid, address)?;
            loop {
                self.step_one(tid, deadline)?;
                if !self
                    .threads
                    .get(&tid)
                    .is_some_and(|thread| matches!(thread.stop, Some(Stop::Interrupt)))
                    || software::pc(tid)? != address
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(error("software single-step interrupted after its deadline"));
                }
            }
            if self.foreign_software || self.exec_observed() {
                return Err(error(
                    "target address space changed during software single-step",
                ));
            }
            // AArch64 watchpoints can interrupt the original instruction before it
            // executes. Leave its bytes in place while the session handles that hit.
            if cfg!(target_arch = "aarch64")
                && self
                    .threads
                    .get(&tid)
                    .is_some_and(|t| matches!(t.stop, Some(Stop::Breakpoint { .. })))
                && software::pc(tid)? == address
            {
                return Ok(true);
            }
            Ok(false)
        })();
        if !matches!(result, Ok(true)) && !self.foreign_software && !self.exec_observed() {
            self.rearm_software(address)?;
        }
        result
    }

    pub fn rearm_software(&self, address: u64) -> Result<()> {
        if let Ok(tid) = self.stopped_tid() {
            // The old instruction may have unmapped or changed its own page.
            let patch = &self.patches[&address];
            if modules::private_code_mapping(&self.root, address, true)?.as_ref()
                != Some(&patch.mapping)
                || software::read_instruction(tid, address)? != patch.original
            {
                return Err(error(
                    "software breakpoint instruction changed during single-step",
                ));
            }
            software::write_instruction(tid, address, software::TRAP)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn continue_until_stop(&mut self, tid: i32, deadline: Instant) -> Result<()> {
        if Instant::now() >= deadline {
            return Err(error("step deadline reached"));
        }
        self.resume(tid)?;
        self.wait_for_thread(tid, deadline)
    }

    pub(crate) fn wait_for_thread(&mut self, tid: i32, deadline: Instant) -> Result<()> {
        loop {
            self.poll()?;
            self.detach_foreign_children()?;
            if self
                .threads
                .get(&tid)
                .is_none_or(|thread| thread.stop.is_some())
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(error("single-step deadline reached"));
            }
            self.wait_for_change(deadline)?;
        }
    }

    // Crossing an SVC/SYSCALL via SINGLESTEP can block for arbitrarily
    // long and produces an ambiguous SIGTRAP on both supported platforms.
    // Stop at *entry* instead. At that point the original instruction is
    // behind us and a software patch can already be put back.
    pub(crate) fn at_syscall(&self, tid: i32, pc: u64) -> bool {
        let pid = Pid::from_raw(tid);
        let read = |addr| ptrace::read(pid, addr as ptrace::AddressType).ok();
        #[cfg(target_arch="aarch64")]
        {
            let Some(word) = read(pc & !7) else { return false };
            ((word as u64 >> ((pc & 7)*8)) as u32 & 0xffe0001f) == 0xd4000001
        }
        #[cfg(target_arch="x86_64")]
        {
            let word = read(pc).or_else(|| Some(read(pc.checked_sub(6)?)? >> 48));
            matches!(word.map(|v|v as u16),Some(0x050f | 0x80cd))
        }
    }

    pub(crate) fn syscall_stop(&mut self,tid:i32,deadline:Instant)->Result<()> {
        self.step_syscall(tid)?;
        self.wait_for_thread(tid,deadline)
    }

    pub fn step_one(&mut self, tid: i32, deadline: Instant) -> Result<Option<Stop>> {
        if Instant::now() >= deadline {
            return Err(error("single-step deadline reached"));
        }
        if self.at_syscall(tid, software::pc(tid)?) {
            self.syscall_stop(tid, deadline)?;
            return Ok(self.threads.get(&tid).and_then(|t| t.stop));
        }
        let exec_pc = self.start_single_step(tid, false)?;
        self.wait_for_thread(tid, deadline)?;
        if self.retry_exec_step(tid, exec_pc)? {
            return self.step_one(tid, deadline);
        }
        Ok(self.threads.get(&tid).and_then(|thread| thread.stop))
    }

    pub(crate) fn step_syscall(&mut self, tid: i32) -> Result<()> {
        self.invalidate_reads();
        let thread = self.threads.get_mut(&tid).ok_or_else(|| error("unknown thread"))?;
        ptrace::syscall(Pid::from_raw(tid), None)?;
        Stop::Syscall.audit(self.pid,tid,thread.identity,"resumed");
        thread.stop = None;
        Ok(())
    }

    pub(crate) fn start_single_step(&mut self, tid: i32, syscall_exit: bool) -> Result<Option<u64>> {
        self.invalidate_reads();
        let thread = self.threads.get_mut(&tid).ok_or_else(|| error("unknown thread"))?;
        if !matches!(
            thread.stop,
            Some(
                Stop::Interrupt
                    | Stop::ExecBoundary
                    | Stop::Step
                    | Stop::Software { .. }
                    | Stop::Breakpoint { .. }
            )
        ) && !(syscall_exit && matches!(thread.stop, Some(Stop::Syscall))) {
            return Err(error(
                "thread has no debugger stop eligible for single-step",
            ));
        }
        let exec_pc = matches!(thread.stop, Some(Stop::ExecBoundary))
            .then(|| software::pc(tid))
            .transpose()?;
        ptrace::step(Pid::from_raw(tid), None)?;
        Stop::Step.audit(self.pid,tid,thread.identity,"resumed");
        thread.stop = None;
        thread.stepping = true;
        Ok(exec_pc)
    }

    pub(crate) fn retry_exec_step(&mut self, tid: i32, exec_pc: Option<u64>) -> Result<bool> {
        let stop = self.threads.get(&tid).and_then(|thread| thread.stop);
        // Some kernels first report the synthetic trap from completing exec.
        // User-directed traps and traps from executed instructions are retained.
        if let Some(pc) = exec_pc
            && matches!(stop, Some(Stop::Delivery(Signal::SIGTRAP)))
            && software::pc(tid)? == pc
            && ptrace::getsiginfo(Pid::from_raw(tid)).is_ok_and(|info| {
                matches!(info.si_code, libc::TRAP_BRKPT | libc::SI_KERNEL)
                    || (info.si_code == libc::SI_USER && unsafe { info.si_pid() } == 0)
            })
        {
            self.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
            return Ok(true);
        }
        Ok(false)
    }

    pub fn exec_observed(&self) -> bool {
        self.threads
            .values()
            .any(|t| matches!(t.stop, Some(Stop::Event(libc::PTRACE_EVENT_EXEC))))
    }

    pub fn read_word(&self, addr: u64, size: usize) -> Result<u64> {
        let result = read_process_word(self.pid.as_raw(), addr, size);
        self.verify_identity()?;
        result
    }

    pub(crate) fn read_prefix(&self, address: u64, bytes: &mut [u8]) -> Result<usize> {
        let result = read_process_prefix(self.pid.as_raw(), address, bytes, || true);
        self.finish_read(bytes, result)
    }

    /// One speculative transfer over a validated data object. A short
    /// transfer is discarded by the caller, with no page-by-page retries.
    pub(crate) fn read_window(&self, address: u64, bytes: &mut [u8]) -> Result<usize> {
        let result = read_process_memory(self.pid.as_raw(), address, bytes);
        self.finish_read(bytes, result)
    }

    pub(crate) fn read_code_prefix(&self, address: u64, bytes: &mut [u8]) -> Result<usize> {
        let count = self.read_prefix(address, bytes)?;
        let width = if cfg!(target_arch = "aarch64") { 4 } else { 1 };
        let end = address.saturating_add(count as u64);
        for (&site, patch) in self.patches.range(address.saturating_sub(width - 1)..end) {
            if modules::private_code_mapping(&self.root, site, false)?.as_ref()
                != Some(&patch.mapping)
            {
                continue;
            }
            for (offset, byte) in patch.original.to_le_bytes()[..width as usize]
                .iter()
                .enumerate()
            {
                if let Some(index) = (site + offset as u64).checked_sub(address)
                    && index < count as u64
                {
                    let expected = software::TRAP.to_le_bytes()[offset];
                    if bytes[index as usize] == expected {
                        bytes[index as usize] = *byte;
                    }
                }
            }
        }
        Ok(count)
    }

    pub fn read_memory(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let result = read_process_memory_exact(self.pid.as_raw(), addr, buf);
        self.finish_read(buf, result)
    }

    pub fn write_memory(&self, addr: u64, buf: &[u8]) -> Result<()> {
        self.invalidate_reads();
        let len = buf.len();
        addr.checked_add(len as u64)
            .ok_or_else(|| error("invalid remote write range"))?;
        let remote = [uio::RemoteIoVec {
            base: usize::try_from(addr)?,
            len,
        }];
        self.verify_identity()?;
        let got = uio::process_vm_writev(self.pid, &[IoSlice::new(buf)], &remote)?;
        if got != len {
            return Err(error(format!("short remote write: {got}/{len}")));
        }
        Ok(())
    }

    pub fn close(&mut self) -> Cleanup {
        self.close_with_signal_delivery(true)
    }

    pub(crate) fn close_with_signal_delivery(&mut self, deliver_signals: bool) -> Cleanup {
        self.follow_fork = false;
        self.follow_child = None;
        let before: Vec<_> = self.threads.keys().copied().collect();
        let mut cleanup = Cleanup::default();
        // Release threads already in a ptrace stop before waiting for any
        // uninterruptible thread. Detach forwards real signal-delivery stops.
        if !self.monitored {
            self.detach_stopped(&mut cleanup, deliver_signals);
        }
        if !self.threads.is_empty() {
            let interrupt = self.request_stops().err();
            let wait = self
                .wait_for_stops(Instant::now() + Duration::from_millis(250))
                .err();
            if let Some(link) = self.redirected.take()
                && !self.exec_observed()
                && !self.threads.is_empty()
                && let Err(e) = self.stopped_tid().and_then(|tid| link.disarm(tid))
            {
                cleanup.software_restore_error = Some(e.to_string());
            }
            if !self.patches.is_empty() && !self.exec_observed() && !self.threads.is_empty() {
                if let Err(error) = self.rewind_software_stops() {
                    cleanup.software_restore_error = Some(error.to_string());
                }
                let restore_error = self
                    .stopped_tid()
                    .and_then(|tid| self.restore_bytes(tid, &self.root))
                    .err()
                    .map(|e| format!("restore software breakpoints: {e}"));
                cleanup.software_restore_error = restore_error.or(cleanup.software_restore_error);
            }
            self.detach_stopped(&mut cleanup, deliver_signals);
            self.patches.clear();
            for (tid, _) in std::mem::take(&mut self.threads) {
                cleanup.threads.push(CleanupThread {
                    tid,
                    outcome: "failed",
                    group_stop_before_detach: false,
                    preserved_group_stop: false,
                    state_after_detach: None,
                    forwarded_signal: None,
                    detail: Some(wait.as_ref().or(interrupt.as_ref()).map_or_else(
                        || "thread did not reach a detachable stop".to_owned(),
                        ToString::to_string,
                    )),
                });
            }
        }
        for tid in before {
            if !cleanup.threads.iter().any(|row| row.tid == tid) {
                cleanup.threads.push(CleanupThread {
                    tid,
                    outcome: "exited",
                    group_stop_before_detach: false,
                    preserved_group_stop: false,
                    state_after_detach: None,
                    forwarded_signal: None,
                    detail: None,
                });
            }
        }
        // A detached task can briefly be runnable as it returns through the
        // kernel's group-stop path. Observe after every thread was detached.
        let deadline = Instant::now() + Duration::from_millis(25);
        loop {
            let mut pending_group_stop = false;
            for row in &mut cleanup.threads {
                if row.outcome != "detached" || row.preserved_group_stop {
                    continue;
                }
                row.state_after_detach = Status::read(&task_path(&self.root, row.tid))
                    .ok()
                    .and_then(|s| s.state());
                row.preserved_group_stop =
                    row.group_stop_before_detach && row.state_after_detach.as_deref() == Some("T");
                pending_group_stop |= row.group_stop_before_detach && !row.preserved_group_stop;
            }
            if !pending_group_stop || Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(1));
        }
        cleanup.threads.sort_unstable_by_key(|row| row.tid);
        cleanup
    }

    fn detach_stopped(&mut self, result: &mut Cleanup, deliver_signals: bool) {
        let tids: Vec<_> = self
            .threads
            .iter()
            .filter_map(|(&tid, t)| t.stop.map(|_| tid))
            .rev()
            .collect();
        for tid in tids {
            let Some(thread) = self.threads.remove(&tid) else {
                continue;
            };
            let stop = thread.stop.expect("selected stopped thread");
            let signal = match stop {
                Stop::Delivery(sig) if deliver_signals => Some(sig as i32),
                Stop::UnnamedDelivery(sig) if deliver_signals => Some(sig),
                _ => None,
            };
            let rewind = if let Stop::Software { address, .. } = stop {
                software::set_pc(tid, address).err()
            } else {
                None
            };
            // On x86 PTRACE_DETACH does not clear DR7 in the tracee.
            let disarm = if self.monitored && !matches!(stop, Stop::Event(libc::PTRACE_EVENT_EXEC))
            {
                crate::breakpoint::disarm(tid).err()
            } else {
                None
            };
            let foreign_cleanup = if thread.newborn
                && !self.patches.is_empty()
                && !task_path(&self.root, tid).is_dir()
            {
                self.restore_bytes(tid, Path::new(&format!("/proc/{tid}")))
                    .err()
            } else {
                None
            };
            let recovery = rewind.or(disarm).or(foreign_cleanup);
            let (outcome, detail) =
                match forward_signal(libc::PTRACE_DETACH as _, tid, signal.unwrap_or(0)) {
                    Ok(()) if recovery.is_none() => ("detached", None),
                    Ok(()) => (
                        "failed",
                        recovery.map(|e| format!("detached after breakpoint recovery failed: {e}")),
                    ),
                    Err(Errno::ESRCH) if !task_path(&self.root, tid).is_dir() => ("exited", None),
                    Err(e) => ("failed", Some(format!("PTRACE_DETACH: {e}"))),
                };
            stop.audit(self.pid,tid,thread.identity,outcome);
            result.threads.push(CleanupThread {
                tid,
                outcome,
                detail,
                group_stop_before_detach: matches!(stop, Stop::Group(_)),
                preserved_group_stop: false,
                state_after_detach: None,
                forwarded_signal: (outcome == "detached").then_some(signal).flatten(),
            });
        }
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) fn read_process_word(pid: i32, address: u64, size: usize) -> Result<u64> {
    if !(1..=8).contains(&size) {
        return Err(error("invalid remote read range"));
    }
    let mut bytes = [0; 8];
    read_process_memory_exact(pid, address, &mut bytes[..size])?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_process_memory_exact(pid: i32, address: u64, bytes: &mut [u8]) -> Result<()> {
    let got = read_process_memory(pid, address, bytes)?;
    if got != bytes.len() {
        return Err(error(format!("short remote read: {got}/{}", bytes.len())));
    }
    Ok(())
}

pub(crate) fn read_process_memory(pid: i32, address: u64, bytes: &mut [u8]) -> Result<usize> {
    let size = bytes.len();
    if address.checked_add(size as u64).is_none() {
        return Err(error("invalid remote read range"));
    }
    let local = &mut [IoSliceMut::new(bytes)];
    let remote = [uio::RemoteIoVec {
        base: usize::try_from(address)?,
        len: size,
    }];
    Ok(uio::process_vm_readv(Pid::from_raw(pid), local, &remote)?)
}

pub(crate) fn read_process_prefix(
    pid: i32,
    address: u64,
    bytes: &mut [u8],
    allowed: impl Fn() -> bool,
) -> Result<usize> {
    if address.checked_add(bytes.len() as u64).is_none() {
        return Err(error("invalid remote read range"));
    }
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .ok()
        .filter(|size| *size > 0)
        .unwrap_or(4096);
    let mut offset = 0;
    while offset < bytes.len() && allowed() {
        let current = address + offset as u64;
        let end = bytes
            .len()
            .min(offset + (page_size - current % page_size) as usize);
        let got = match read_process_memory(pid, current, &mut bytes[offset..end]) {
            Ok(got) => got,
            Err(issue) if issue.downcast_ref::<Errno>() == Some(&Errno::EFAULT) || offset > 0 => {
                break;
            }
            Err(issue) => return Err(issue),
        };
        offset += got;
        if offset != end {
            break;
        }
    }
    Ok(offset)
}

#[cfg(test)]
mod process_identity_tests {
    use super::*;

    #[test]
    fn pidfd_rejects_read_results_after_exit_and_reap() -> Result<()> {
        use std::process::{Command, Stdio};
        // The child waits for EOF, even if a test assertion unwinds.
        let mut child = Command::new("cat").stdin(Stdio::piped()).spawn()?;
        let pid = child.id() as i32;
        let root = PathBuf::from(format!("/proc/{pid}"));
        let start = start_ticks(&root)?;
        assert!(Trace::new(pid, &root, start.wrapping_add(1)).is_err());
        let mut trace = Trace::new(pid, &root, start)?;
        trace.verify_identity()?;
        let pidfd = trace.pidfd.is_ok();
        if pidfd {
            // A live procfs entry must not hide a dead descriptor. Conversely,
            // a missing stat file must not invalidate a live descriptor.
            trace.root = PathBuf::new();
            trace.verify_identity()?;
            trace.root = PathBuf::from("/proc/self");
            trace.start_ticks = start_ticks(&trace.root)?;
        }
        drop(child.stdin.take());
        if let Ok(fd) = trace.pidfd() {
            let mut event = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            while unsafe { libc::poll(&mut event, 1, 2000) } < 0 {
                assert_eq!(Errno::last(), Errno::EINTR);
            }
            assert_ne!(event.revents & libc::POLLIN, 0);
            assert!(trace.verify_identity().is_err());
        }
        assert!(child.wait()?.success());
        // Simulate reuse without racing the system PID allocator. The numeric
        // lookup can now succeed against a different, readable address space.
        let source = [42u8; 8];
        let addr = source.as_ptr() as u64;
        let mut bytes = [0; 8];
        trace.pid = Pid::this();
        read_process_memory_exact(trace.pid.as_raw(), addr, &mut bytes)?;
        assert_eq!(bytes, source);
        assert!(trace.read_memory(addr, &mut bytes).is_err());
        assert_eq!(bytes, [0; 8]);
        assert!(trace.read_prefix(addr, &mut bytes).is_err());
        assert_eq!(bytes, [0; 8]);
        assert!(trace.read_word(addr, 8).is_err());
        let mut destination = [42u8; 8];
        assert!(trace.write_memory(destination.as_mut_ptr() as u64, &[0; 8]).is_err());
        assert_eq!(destination, [42; 8]);
        Ok(())
    }

    #[test]
    fn unsupported_pidfd_checks_proc_start_time() -> Result<()> {
        let root = Path::new("/proc/self");
        let start = start_ticks(root)?;
        let mut trace = Trace::new(std::process::id() as i32, root, start)?;
        trace.pidfd = Err(Errno::ENOSYS);
        trace.verify_identity()?;
        trace.start_ticks = start.wrapping_add(1);
        assert!(trace.verify_identity().is_err());
        assert_eq!(trace.pidfd().unwrap_err(), Errno::ENOSYS);
        Ok(())
    }
}
