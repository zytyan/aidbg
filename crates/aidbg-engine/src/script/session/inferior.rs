use super::target::{DEADLINE, Live};
use crate::{Result, breakpoint, error, modules, regs, trace::Stop};
use nix::{
    libc,
    sys::{ptrace, signal::Signal},
    unistd::Pid,
};
use std::time::Instant;
use std::sync::{Arc, atomic::{AtomicBool,Ordering}};

#[cfg(target_arch = "x86_64")]
const SYSCALL: &[u8] = &[0x0f, 0x05];
#[cfg(target_arch = "aarch64")]
const SYSCALL: &[u8] = &[0x01, 0, 0, 0xd4];
const RETURN_OFFSET: u64 = 16;
const NEXT_OFFSET: u64 = 32;

mod native;
pub(super) mod shared;
pub use shared::{CStorage,CWindow};
enum Deferred {
    Syscall(libc::user_regs_struct),
    Call(native::Call),
}

/// The caller was still finishing its previous timed syscall. A failure
/// here cannot have transferred a script pointer to the requested callee.
#[derive(Debug)]
pub struct BeforeDispatch(String);
impl std::fmt::Display for BeforeDispatch {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {f.write_str(&self.0)}
}
impl std::error::Error for BeforeDispatch {}

/// The original thread may first have to finish a timed syscall. These
/// checks therefore travel with the call all the way to the actual resume.
pub struct CDispatch {
    pub cancel: Arc<AtomicBool>,
    pub shutdown: Arc<AtomicBool>,
    pub deadline: Instant,
    pub started: Arc<AtomicBool>,
    pub dependencies: Arc<super::target::CDependencies>,
}
impl CDispatch {
    fn check(&self) -> Result<()> {
        if self.cancel.load(Ordering::Acquire) || self.shutdown.load(Ordering::Acquire) {
            return Err(error("C_CANCELLED: target call cancelled before dispatch"));
        }
        if Instant::now() >= self.deadline {
            return Err(error("C_LIMIT: dispatch deadline expired"));
        }
        Ok(())
    }
}

pub(super) struct Injection {
    tid: i32,
    syscall: bool,
    deferred: Option<Deferred>,
    identity: u64,
    address: u64,
    name: Option<String>,
    start: Instant,
    audit: Option<std::sync::Arc<str>>,
    sp: u64,
    caller: u64,
    returns: String,
    general: libc::user_regs_struct,
    vectors: Vec<u8>,
    stop: Stop,
    owner: crate::trace::control::Control,
    observation:(u64,Instant),
    follow_fork: bool,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum CallValue {
    Raw(aidbg_model::Bytes),
    Syscall([i64;1]),
    Expression(super::target::api::Evaluation),
}

impl Injection {
    fn result(&self) -> Result<CallValue> {
        if self.syscall {
            let word = return_word(&ptrace::getregs(Pid::from_raw(self.tid))?) as i64;
            if matches!(word,-512 | -513 | -514 | -516) {
                return Err(error("Injected syscall interrupted. Result unknown. Do not retry automatically."));
            }
            return Ok(CallValue::Syscall([word]));
        }
        let width = scalar_width(&self.returns)?;
        let mut raw = [0;8];
        if self.returns.starts_with('f') {
            let mut vectors = regs::read_vectors(self.tid)?;
            raw[..width].copy_from_slice(vector_slice(&mut vectors,width)?);
        } else if width != 0 {
            raw = return_word(&ptrace::getregs(Pid::from_raw(self.tid))?).to_le_bytes();
            raw[width..].fill(0);
        }
        if self.name.is_none() {
            return Ok(CallValue::Raw(aidbg_model::Bytes(raw[..width].to_vec())));
        }
        let value = super::target::decode_scalar(&self.returns,raw);
        Ok(CallValue::Expression(super::target::api::Evaluation {
            r#type:Some(self.returns.clone()), text:value.to_string(), value,
        }))
    }
}


#[derive(Clone, Copy)]
pub struct Scratch {
    code: u64,
    size: u64,
    next: u64,
}

impl Scratch {
    pub(in crate::script::session) fn range(self)->std::ops::Range<u64>{self.code..self.code+self.size}
    pub fn next_stop(self) -> Option<u64> {
        (self.next + 16 <= self.size).then_some(self.code + self.next)
    }

    pub fn retain_stop(&mut self, pad: u64) {
        self.next = pad - self.code + 16;
    }
}

impl Live {
    pub(super) fn protected_return(&self,_tid:i32)->Result<bool>{
        #[cfg(target_arch="x86_64")]
        let protected=crate::procfs::Status::read(&crate::procfs::task_path(&self.root,_tid))?
            .field("x86_Thread_features").is_some_and(|s|s.split_whitespace().any(|v|v=="shstk"));
        // Conservatively exclude GCS-capable hosts until the per-thread
        // state of guarded control stacks can be queried on all kernels.
        #[cfg(target_arch="aarch64")]
        let protected=unsafe{libc::getauxval(libc::AT_HWCAP)} & (1<<32)!=0;
        Ok(protected)
    }
    fn vdso_syscall(&self) -> Result<u64> {
        let (_, map) = modules::map_entries(&self.root)?
            .into_iter()
            .find(|(backing, _)| backing.path == b"[vdso]")
            .ok_or_else(|| crate::unsupported("target has no vDSO syscall entry"))?;
        let length = usize::try_from(map.end - map.start)?;
        if length > 1024 * 1024 {
            return Err(error("vDSO exceeds size limit"));
        }
        let mut bytes = vec![0; length];
        self.trace.read_memory(map.start, &mut bytes)?;
        let offset = bytes
            .windows(SYSCALL.len())
            .enumerate()
            .position(|(offset, code)| {
                code == SYSCALL && (cfg!(target_arch = "x86_64") || offset.is_multiple_of(4))
            })
            .ok_or_else(|| crate::unsupported("vDSO contains no syscall instruction"))?;
        Ok(map.start + offset as u64)
    }

    fn injection_stop(&self, tid:i32) -> Result<Stop> {
        let t = self.trace.threads.get(&tid).ok_or_else(|| error("target thread exited"))?;
        match t.stop {
            Some(stop @ (Stop::Interrupt | Stop::ExecBoundary | Stop::Step)) => Ok(stop),
            Some(stop @ (Stop::Breakpoint {..} | Stop::Software {..}))
                if t.control.held() && t.control.handled => Ok(stop),
            _ => Err(error("Thread has a pending target event. Wait for the pending event to finish before calling a function.")),
        }
    }

    fn save_caller(&mut self, tid:i32, stop:Stop) -> Result<libc::user_regs_struct> {
        let mut general = ptrace::getregs(Pid::from_raw(tid))?;
        #[cfg(target_arch="x86_64")]
        {
            if let Stop::Software{address}=stop { general.rip=address; }
            // The syscall-exit restart fixup belongs to the original kernel
            // return, not to our later register restore. Materialize it before
            // borrowing the thread, otherwise libc can see errno 512..516.
            if matches!(stop,Stop::Interrupt) && general.orig_rax!=u64::MAX
                && matches!(general.rax as i64,-512 | -513 | -514 | -516) {
                let site=general.rip.checked_sub(2).ok_or("invalid interrupted syscall PC")?;
                if !self.trace.at_syscall(tid,site) {
                    return Err(error("Cannot safely restart this interrupted syscall"));
                }
                general.rip=site;
                general.rax=if general.rax as i64 == -516 {libc::SYS_restart_syscall as u64} else {general.orig_rax};
                general.orig_rax=u64::MAX;
            }
        }
        #[cfg(target_arch="aarch64")]
        {
            if let Stop::Software{address}=stop { general.pc=address; }
            // At an interrupt the kernel has rewound PC to SVC but hasn't
            // selected restart_syscall yet. Snapshotting x8 now would restart
            // a relative timer from zero. Observe the actual entry, cancel it
            // before execution and save the kernel-selected number instead.
            if matches!(stop,Stop::Interrupt) && self.trace.at_syscall(tid,general.pc)
                && matches!(general.regs[8] as libc::c_long,libc::SYS_nanosleep |
                    libc::SYS_clock_nanosleep | libc::SYS_futex | libc::SYS_restart_syscall)
            {
                let deadline=Instant::now()+DEADLINE;
                self.syscall_boundary(tid, true, deadline)?;
                general.regs[8]=ptrace::getregs(Pid::from_raw(tid))?.regs[8];
                let mut skip:i32=-1;
                let io=libc::iovec{iov_base:std::ptr::addr_of_mut!(skip).cast(),iov_len:4};
                // NT_ARM_SYSTEM_CALL changes the in-flight syscall number.
                nix::errno::Errno::result(unsafe {
                    libc::ptrace(libc::PTRACE_SETREGSET as _,tid,0x404usize,&io)
                })?;
                self.syscall_boundary(tid, false, deadline)?;
                ptrace::setregs(Pid::from_raw(tid),general)?;
                self.trace.threads.get_mut(&tid).unwrap().stop=Some(stop);
            }
        }
        Ok(general)
    }

    fn syscall_boundary(&mut self,tid:i32,entry:bool,deadline:Instant)->Result<()> {
        self.trace.syscall_stop(tid,deadline)?;
        if !matches!(self.trace.threads.get(&tid).and_then(|t| t.stop),Some(Stop::Syscall))
            || super::syscalls::is_entry(tid)? != entry {
            return Err(error("syscall injection interrupted by a target event"));
        }
        Ok(())
    }

    // Only setup and teardown of debugger-owned mappings use this
    // synchronous path. Public syscalls yield to the normal event loop.
    fn raw_syscall(&mut self,tid:i32,instruction:u64,number:u64,args:&[u64])->Result<u64> {
        let stop=self.injection_stop(tid)?;
        let original=self.save_caller(tid,stop)?;
        let pid=Pid::from_raw(tid);
        let mut working=original;
        set_syscall(&mut working,instruction,number,args);
        breakpoint::disarm(tid)?;
        let outcome=(|| {
            ptrace::setregs(pid,working)?;
            self.syscall_boundary(tid,true,Instant::now()+DEADLINE)?;
            self.syscall_boundary(tid,false,Instant::now()+DEADLINE)?;
            Ok(return_word(&ptrace::getregs(pid)?))
        })();
        self.restore_inferior(tid,original,stop,None)?;
        outcome
    }

    pub fn prepare_scratch(&mut self, selected: Option<i32>) -> Result<()> {
        if self.scratch.is_some() {
            return Ok(());
        }
        if !self.auto_scratch {
            return Err(error("scratchpad disabled. Calls require a target started or attached with scratchpad enabled."));
        }
        let tid = selected
            .or_else(|| self.tids().first().copied())
            .ok_or_else(|| error("target process no longer exists"))?;
        self.with_frozen(|live| {
            let site = live.vdso_syscall()?;
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page = u64::try_from(page)
                .ok()
                .filter(|size| size.is_power_of_two())
                .ok_or_else(|| error("could not determine page size"))?;
            let size = page;
            let code = syscall_ok(live.raw_syscall(
                tid,
                site,
                libc::SYS_mmap as u64,
                &[
                    0,
                    size,
                    (libc::PROT_READ | libc::PROT_WRITE) as u64,
                    (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                    u64::MAX,
                    0,
                ],
            )?)?;
            let setup = (|| {
                live.trace.write_memory(code, SYSCALL)?;
                // A private return trap. Never patch the callee or single-step its body.
                live.trace.write_memory(code + RETURN_OFFSET, &crate::software_breakpoint::TRAP.to_ne_bytes())?;
                // Each trap has room for an interrupted call's return stub.
                let mut stops = vec![0u8; (page - NEXT_OFFSET) as usize];
                for slot in stops.as_chunks_mut::<16>().0 {
                    slot[..4].copy_from_slice(&crate::software_breakpoint::TRAP.to_ne_bytes());
                }
                live.trace.write_memory(code + NEXT_OFFSET, &stops)?;
                syscall_ok(live.raw_syscall(
                    tid,
                    site,
                    libc::SYS_mprotect as u64,
                    &[code, page, (libc::PROT_READ | libc::PROT_EXEC) as u64],
                )?)?;
                Ok(())
            })();
            if let Err(err) = setup {
                let _ = live.raw_syscall(tid, site, libc::SYS_munmap as u64, &[code, size]);
                return Err(err);
            }
            live.scratch = Some(Scratch {
                code,
                size,
                next: NEXT_OFFSET,
            });
            Ok(())
        })
    }

    pub fn release_scratch(&mut self) {
        let Some(scratch) = self.scratch.take() else {
            return;
        };
        // A retired return stub can still be referenced after detach.
        if scratch.next > NEXT_OFFSET {return}
        let Some(tid) = self.tids().first().copied() else {
            return;
        };
        let _ = self.with_stopped(tid, |live| {
            let site = live.vdso_syscall()?;
            live.raw_syscall(
                tid,
                site,
                libc::SYS_munmap as u64,
                &[scratch.code, scratch.size],
            )?;
            Ok(())
        });
    }

    pub fn syscall(&mut self, tid: i32, number: u64, args: &[u64]) -> Result<u64> {
        self.require_idle_call()?;
        if let Some(scratch) = self.scratch {
            self.with_stopped(tid, |live| {
                live.raw_syscall(tid, scratch.code, number, args)
            })
        } else {
            self.with_frozen(|live| {
                let site = live.vdso_syscall()?;
                live.raw_syscall(tid, site, number, args)
            })
        }
    }

    pub fn memory_operation(&mut self, tid: i32, operation: MemoryAction) -> Result<u64> {
        let (size, value) = match &operation {
            MemoryAction::Allocate(a) => (a.size, a.prot.as_deref().unwrap_or("rw")),
            MemoryAction::Free(a) => (a.size, "none"),
            MemoryAction::Protect(a) => (a.size, a.prot.as_str()),
        };
        if size == 0 {
            return Err(error("expected a positive mapping size"));
        }
        let prot = || -> Result<u64> {
            if !matches!(value, "none" | "r" | "w" | "x" | "rw" | "rx" | "wx" | "rwx") {
                return Err(error("invalid memory protection"));
            }
            Ok(((i32::from(value.contains('r')) * libc::PROT_READ)
                | (i32::from(value.contains('w')) * libc::PROT_WRITE)
                | (i32::from(value.contains('x')) * libc::PROT_EXEC)) as u64)
        };
        match &operation {
            MemoryAction::Allocate(_) => {
                let address = syscall_ok(self.syscall(
                    tid,
                    libc::SYS_mmap as u64,
                    &[
                        0,
                        size,
                        prot()?,
                        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
                        u64::MAX,
                        0,
                    ],
                )?)?;
                Ok(address)
            }
            MemoryAction::Free(args) => {
                syscall_ok(self.syscall(tid, libc::SYS_munmap as u64, &[args.address.0, size])?)?;
                Ok(0)
            }
            MemoryAction::Protect(args) => {
                syscall_ok(self.syscall(
                    tid,
                    libc::SYS_mprotect as u64,
                    &[args.address.0, size, prot()?],
                )?)?;
                Ok(0)
            }
        }
    }

    fn restore_inferior(
        &mut self,
        tid: i32,
        general: libc::user_regs_struct,
        stop: Stop,
        vectors: Option<&mut [u8]>,
    ) -> Result<()> {
        if self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|thread| thread.stop.is_none())
        {
            self.trace.stop_thread(tid, Instant::now() + DEADLINE)?;
        }
        let thread = self
            .trace
            .threads
            .get_mut(&tid)
            .ok_or_else(|| error("target thread exited during injection"))?;
        if let Some(Stop::Delivery(signal)) = thread.stop
            && matches!(
                signal,
                Signal::SIGSEGV | Signal::SIGBUS | Signal::SIGILL | Signal::SIGFPE
            )
            && ptrace::getsiginfo(Pid::from_raw(tid)).is_ok_and(|info| info.si_code > 0)
        {
            // A synchronous fault from the injected call must not be delivered at the restored PC.
            thread.stop = Some(Stop::Interrupt);
        }
        if matches!(
            thread.stop,
            Some(Stop::Step | Stop::Interrupt | Stop::Breakpoint { .. } | Stop::Syscall)
        ) {
            thread.stop = Some(stop);
        }
        let general = ptrace::setregs(Pid::from_raw(tid), general);
        let vectors = vectors.map_or(Ok(()), |vectors| regs::set_vectors(tid, vectors));
        let program = self.program(tid);
        general?;
        vectors?;
        program
    }

    pub fn calling(&self) -> bool { self.injection.is_some() }

    pub fn call_status(&self) -> Option<String> {
        let call = self.injection.as_ref()?;
        Some(format!("Target call in progress: {} at {:#x}, TID {}, {} ms elapsed. Do not retry.",
            if call.deferred.is_some() {"waiting for original timed syscall"} else { call.name.as_deref().unwrap_or("C function") }, call.address, call.tid, call.start.elapsed().as_millis()))
    }

    pub fn require_idle_call(&self) -> Result<()> {
        if self.calling() { return Err(error(self.call_status().unwrap())); }
        Ok(())
    }

    fn validate_caller(&self,tid:i32)->Result<()> {
        self.require_idle_call()?;
        if self.has_steps() || self.fatal_pending() || self.trace.awaiting_fork() {
            return Err(error("Cannot start a target call during a step, pending fatal signal or fork transition"));
        }
        if self.trace.threads.iter().any(|(&other,t)|other != tid && t.control.held()) {
            return Err(error("A target call cannot hold other threads paused. Use c_run with tid and no group pause."));
        }
        Ok(())
    }

    // A nested wait (even one in libc) can overwrite the kernel's one
    // restart_block. Let the original wait finish before borrowing that
    // thread. Other threads and the session event loop remain runnable.
    fn defer_injection(&mut self,tid:i32,general:&libc::user_regs_struct,syscall:Option<u64>)->Result<bool> {
        #[cfg(target_arch="aarch64")]
        let (nr,pc)=(general.regs[8],general.pc);
        #[cfg(target_arch="x86_64")]
        let (nr,pc)=(general.rax,general.rip);
        if nr==libc::SYS_restart_syscall as u64 && self.trace.at_syscall(tid,pc)
            && !matches!(syscall.map(|n|n as libc::c_long),Some(libc::SYS_getpid|libc::SYS_gettid)){
            ptrace::setregs(Pid::from_raw(tid),*general)?;
            self.syscall_boundary(tid,true,Instant::now()+DEADLINE)?;
            self.trace.step_syscall(tid)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn dispatch_syscall(&mut self,tid:i32,working:libc::user_regs_struct)->Result<()> {
        ptrace::setregs(Pid::from_raw(tid),working)?;
        self.syscall_boundary(tid,true,Instant::now()+DEADLINE)?;
        self.trace.step_syscall(tid)
    }

    pub(super) fn start_syscall(&mut self,tid:i32,number:u64,args:&[u64])->Result<()> {
        self.validate_caller(tid)?;
        // A raw fork would resume two tasks at a private syscall site with
        // only one saved caller. C calls have a dedicated fork return pad.
        if matches!(number as libc::c_long,libc::SYS_clone|libc::SYS_clone3)
            || cfg!(target_arch="x86_64") && matches!(number,57|58) {
            return Err(error("Use a declared C wrapper function with c_run and a verified tid."));
        }
        if args.len()>6 {return Err(error("Linux syscalls accept at most six arguments"));}
        let site=match self.scratch { Some(pad)=>pad.code, None=>self.vdso_syscall()? };
        self.with_stopped(tid,|live|{
            let stop=live.injection_stop(tid)?;
            let general=live.save_caller(tid,stop)?;
            let mut working=general;
            set_syscall(&mut working,site,number,args);
            breakpoint::disarm(tid)?;
            let deferred=match live.defer_injection(tid,&general,Some(number)).and_then(|wait|{
                if wait {return Ok(Some(Deferred::Syscall(working)))}
                live.dispatch_syscall(tid,working)?;
                Ok(None)
            }) {
                Ok(deferred)=>deferred,
                Err(e)=>{
                    live.restore_inferior(tid,general,stop,None)?;
                    return Err(e)
                }
            };
            let thread=live.trace.threads.get_mut(&tid).unwrap();
            live.injection=Some(Injection{
                tid,syscall:true,deferred,identity:thread.identity,address:number,name:Some(format!("syscall {number}")),
                start:Instant::now(),audit:crate::audit::current_call(),sp:0,caller:site,
                returns:String::new(), general,vectors:Vec::new(),stop,
                owner:std::mem::take(&mut thread.control),
                observation:thread.observation,
                follow_fork:std::mem::take(&mut live.trace.follow_fork),
            });
            Ok(())
        })
    }

    pub(super) fn start_call(&mut self, tid: i32, args: &CallArgs, name:Option<&str>, permit:Option<CDispatch>) -> Result<()> {
        self.validate_caller(tid)?;
        let address = args.address.0;
        let mapping=modules::private_code_mapping(&self.root,address,true)?
            .ok_or("C function address is not executable or not a private mapping")?;
        let arguments = &args.args;
        if arguments.len() > 128 {
            return Err(error("too many C arguments"));
        }
        let returns = args.returns.as_str();
        scalar_width(returns)?;
        let variadic = args.variadic;
        let fixed = args.fixed.map_or(arguments.len(), |n| n as usize);
        let mut int = Vec::new();
        let mut fp = Vec::new();
        let mut stack = Vec::new();
        for (index, argument) in arguments.iter().enumerate() {
            let floating = argument.kind.starts_with('f');
            let width = scalar_width(&argument.kind)?;
            if width != argument.bytes.0.len() || width == 0 {
                return Err(error("invalid C argument storage"));
            }
            let mut bytes = [0; 8];
            if argument.kind.starts_with('i') && argument.bytes.0[width - 1] & 0x80 != 0 {
                bytes.fill(0xff);
            }
            bytes[..width].copy_from_slice(&argument.bytes.0);
            let mut word = u64::from_le_bytes(bytes);
            if variadic && index >= fixed && argument.kind == "f32" {
                word = (f32::from_bits(word as u32) as f64).to_bits();
            }
            if floating && fp.len() < 8 {
                fp.push(word);
            } else if !floating && int.len() < if cfg!(target_arch = "x86_64") { 6 } else { 8 } {
                int.push(word);
            } else {
                stack.push(word);
            }
        }

        self.prepare_scratch(Some(tid))?;
        let scratch = self.scratch.unwrap();
        self.with_stopped(tid, |live| {
            let stop=live.injection_stop(tid)?;
            let general=live.save_caller(tid,stop)?;
            let mut vectors=vec![];
            let caller=scratch.code+RETURN_OFFSET;
            let args=native::Call{mapping,int,fp,stack,variadic,permit};
            let dispatch=live.defer_injection(tid,&general,None).and_then(|wait|{
                if wait {return Ok((Some(Deferred::Call(args)),0))}
                let top=live.dispatch_native(tid,general,address,caller,args,&mut vectors)?;
                Ok((None,top))
            });
            let (deferred,top)=match dispatch{
                Ok(result)=>result,
                Err(issue)=>{
                    live.restore_inferior(tid,general,stop,(!vectors.is_empty()).then_some(&mut vectors))?;
                    return Err(issue)
                }
            };
            let thread = live.trace.threads.get_mut(&tid).unwrap();
            live.injection = Some(Injection {
                tid, syscall:false, deferred, identity:thread.identity, address, name:name.map(str::to_owned), start:Instant::now(),
                audit:crate::audit::current_call(), sp:top, caller, returns:returns.into(), general, vectors, stop,
                owner:std::mem::take(&mut thread.control),
                observation:thread.observation,
                // The restore point belongs to this process. Never detach
                // the caller to follow a fork while the call is outstanding.
                follow_fork:std::mem::take(&mut live.trace.follow_fork),
            });
            Ok(())
        })
    }

    // Called after waitpid, before ordinary SIGTRAP dispatch. SIGTRAP sent by
    // another process, user breakpoints and intervening signals keep their owners.
    pub(super) fn poll_call(&mut self) -> Result<bool> {
        let Some(call) = &self.injection else { return Ok(false) };
        let tid = call.tid;
        let waiting=call.deferred.is_some();
        let gone = self.trace.exec_observed() ||
            self.trace.threads.get(&tid).is_none_or(|t| t.identity != call.identity);
        let mut fault=None;
        if !gone {
            let Some(stop)=self.trace.threads[&tid].stop else { return Ok(false) };
            if call.deferred.is_some() {
                if !matches!(stop,Stop::Syscall) || super::syscalls::is_entry(tid)? {return Ok(false)}
                let general=ptrace::getregs(Pid::from_raw(tid))?;
                let call=self.injection.as_mut().unwrap();
                call.general=general;
                let deferred=call.deferred.take().unwrap();
                let (address,caller)=(call.address,call.caller);
                if matches!(return_word(&general) as i64,-512 | -513 | -514 | -516) {
                    fault=Some(error("Caller wait was interrupted before injection."));
                } else {
                    let mut vectors=vec![];
                    let dispatched=match deferred {
                        Deferred::Syscall(working)=>self.dispatch_syscall(tid,working).map(|()|0),
                        Deferred::Call(args)=>{
                            if self.has_steps() || self.fatal_pending() || self.trace.awaiting_fork()
                                || self.trace.threads.iter().any(|(&id,t)|id!=tid && t.control.held()) {
                                Err(error("Target control changed before dispatch. Function not started."))
                            }else{
                                self.dispatch_native(tid,general,address,caller,args,&mut vectors)
                            }
                        }
                    };
                    let call=self.injection.as_mut().unwrap();
                    call.vectors=vectors;
                    match dispatched {
                        Ok(top)=>{call.sp=top;return Ok(false)}
                        Err(e)=>fault=Some(e)
                    }
                }
            } else if let Stop::Delivery(sig @ (Signal::SIGSEGV|Signal::SIGBUS|Signal::SIGILL|Signal::SIGFPE))=stop
                && ptrace::getsiginfo(Pid::from_raw(tid))?.si_code>0
                && self.unhandled_fault(tid,sig as i32) {
                fault=Some(error(format!("Injected call faulted with {sig} at {:#x}. Caller registers restored. Side effects may remain. Do not retry.",crate::software_breakpoint::pc(tid)?)));
            } else if call.syscall {
                if !matches!(stop,Stop::Syscall) || super::syscalls::is_entry(tid)? {return Ok(false)}
            } else if !matches!(stop,Stop::Delivery(Signal::SIGTRAP))
                || crate::software_breakpoint::trap_address(tid) != Some(call.caller)
                || !matches!(ptrace::getsiginfo(Pid::from_raw(tid))?.si_code,libc::SI_KERNEL | libc::TRAP_BRKPT) {
                return Ok(false);
            } else if regs::read(tid)?.stack.get(regs::SP)? != call.sp {
                fault=Some(error("C_NATIVE_STACK: unexpected SP at the private return trap. Result unknown. Do not retry."));
            }
        }
        self.trace.call_return=None;
        let mut call = self.injection.take().unwrap();
        self.trace.follow_fork = call.follow_fork;
        let _scope = crate::audit::enter(call.audit.take());
        let address = call.address;
        let result = if gone && waiting {
            Err(error("Target thread exited or executed a new image before dispatch."))
        } else if gone {
            Err(error("Target thread exited or executed a new image during a call. Result unknown. Do not retry."))
        } else {
            let result = match fault {Some(e)=>Err(e),None=>call.result()};
            // Point cleanup may have removed the caller's breakpoint
            // while its original, already rewound PC was saved.
            if let Stop::Software { address } = call.stop && !self.trace.has_patch(address) {
                call.stop = Stop::Interrupt;
            }
            let thread = self.trace.threads.get_mut(&tid).unwrap();
            thread.stop = Some(Stop::Interrupt);
            thread.control = call.owner;
            thread.observation = call.observation;
            let held = thread.control.held();
            self.restore_inferior(tid,call.general,call.stop,(!call.vectors.is_empty()).then_some(&mut call.vectors))
                .and_then(|_| if held { Ok(()) } else { self.resume(tid) })
                .and(result)
        };
        let result=result.map_err(|e|if waiting {Box::new(BeforeDispatch(e.to_string())) as Box<dyn std::error::Error+Send+Sync>}else{e});
        crate::audit::record(||crate::audit::Event::ExprCall{tid,address,
            state:if result.is_ok() {"returned"} else if waiting {"not_started"} else {"result_unknown"}});
        crate::audit::record(||crate::audit::Event::CallDuration{tid,address,elapsed_us:call.start.elapsed().as_micros() as u64});
        self.call_result = Some(result);
        Ok(true)
    }
}

use super::target::api::{CallArgs, MemoryAction};

pub fn scalar_width(kind: &str) -> Result<usize> {
    match kind {
        "void" => Ok(0),
        "u8" | "i8" => Ok(1),
        "u16" | "i16" => Ok(2),
        "u32" | "i32" | "f32" => Ok(4),
        "u64" | "i64" | "ptr" | "f64" => Ok(8),
        _ => Err(crate::unsupported(
            "native calls require scalar C arguments and return types",
        )),
    }
}

fn syscall_ok(word: u64) -> Result<u64> {
    let signed = word as i64;
    if (-4095..0).contains(&signed) {
        Err(std::io::Error::from_raw_os_error(-signed as i32).into())
    } else {
        Ok(word)
    }
}

#[cfg(target_arch = "x86_64")]
fn set_syscall(regs: &mut libc::user_regs_struct, pc: u64, number: u64, args: &[u64]) {
    regs.rip = pc;
    regs.rax = number;
    regs.orig_rax = u64::MAX;
    let slots = [
        &mut regs.rdi,
        &mut regs.rsi,
        &mut regs.rdx,
        &mut regs.r10,
        &mut regs.r8,
        &mut regs.r9,
    ];
    for (slot, value) in slots.into_iter().zip(args) {
        *slot = *value;
    }
}
#[cfg(target_arch = "aarch64")]
fn set_syscall(regs: &mut libc::user_regs_struct, pc: u64, number: u64, args: &[u64]) {
    regs.pc = pc;
    regs.regs[8] = number;
    regs.regs[..args.len()].copy_from_slice(args);
}
#[cfg(target_arch = "x86_64")]
fn set_call(
    regs: &mut libc::user_regs_struct,
    pc: u64,
    sp: u64,
    _ret: u64,
    args: &[u64],
    xmm: usize,
) {
    regs.rip = pc;
    regs.rsp = sp;
    regs.eflags &= !(1 << 10); // System V requires DF clear at function entry.
    regs.rax = xmm as u64;
    regs.orig_rax = u64::MAX;
    let slots = [
        &mut regs.rdi,
        &mut regs.rsi,
        &mut regs.rdx,
        &mut regs.rcx,
        &mut regs.r8,
        &mut regs.r9,
    ];
    for (slot, value) in slots.into_iter().zip(args) {
        *slot = *value;
    }
}
#[cfg(target_arch = "aarch64")]
fn set_call(
    regs: &mut libc::user_regs_struct,
    pc: u64,
    sp: u64,
    ret: u64,
    args: &[u64],
    _fp: usize,
) {
    regs.pc = pc;
    regs.sp = sp;
    regs.regs[30] = ret;
    regs.regs[..args.len()].copy_from_slice(args);
}
fn return_word(regs: &libc::user_regs_struct) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return regs.rax;
    #[cfg(target_arch = "aarch64")]
    return regs.regs[0];
}
fn vector_offset() -> usize {
    if cfg!(target_arch = "x86_64") { 160 } else { 0 }
}

#[cfg(test)]
mod return_methods;

fn vector_slice(bytes: &mut [u8], size: usize) -> crate::Result<&mut [u8]> {
    bytes
        .get_mut(vector_offset()..)
        .and_then(|b| b.get_mut(..size))
        .ok_or_else(|| error("short vector register set"))
}
#[test]
fn short_vectors_rejected() {
    assert!(vector_slice(&mut vec![0; vector_offset() + 15], 16).is_err());
    assert!(vector_slice(&mut vec![0; vector_offset() + 16], 16).is_ok());
}
