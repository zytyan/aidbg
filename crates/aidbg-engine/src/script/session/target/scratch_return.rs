use super::{Live, ReturnPoint, ReturnTrap, Stop};
use crate::{Result, modules, software_breakpoint as software, trace::SavedReturn};
use nix::{libc, sys::ptrace, unistd::Pid};
use std::time::Instant;

impl Live {
    pub(super) fn scratch_next(
        &mut self,
        mut point: ReturnPoint,
        step_call: bool,
        caller_sp: u64,
        locked: bool,
        deadline: Instant,
    ) -> Result<bool> {
        if !self.arm_scratch_return(point, step_call, caller_sp, deadline)? {
            return Ok(false);
        }
        point.trap = ReturnTrap::Scratch;
        self.temporary = Some(point);
        self.run_to_point(point, locked, deadline)
    }

    pub(super) fn arm_scratch_return(
        &mut self, point: ReturnPoint, step_call: bool, caller_sp: u64, deadline: Instant,
    ) -> Result<bool> {
        if self.trace.redirected.is_some() { return Ok(false); }
        let Some(pad) = self.scratch.and_then(|scratch| scratch.next_stop()) else {
            return Ok(false);
        };
        let tid = point.tid;
        let pid = Pid::from_raw(tid);
        #[cfg(target_arch = "x86_64")]
        let protected = crate::procfs::Status::read(&crate::procfs::task_path(&self.root, tid))?
            .field("x86_Thread_features")
            .is_some_and(|s| s.split_whitespace().any(|v| v == "shstk"));
        // Conservatively exclude all GCS-capable hosts (HWCAP_GCS).
        #[cfg(target_arch = "aarch64")]
        let protected = unsafe { libc::getauxval(libc::AT_HWCAP) } & (1 << 32) != 0;
        if protected
            || !matches!(
                modules::private_code_mapping(&self.root, pad, true)?,
                Some(modules::CodeMapping::Anonymous { .. })
            )
            || software::read_instruction(tid, pad)? != software::TRAP
        {
            return Ok(false);
        }
        if step_call {
            self.controlled_step(tid, deadline)?;
        }
        #[cfg(target_arch = "x86_64")]
        let sp = ptrace::getregs(pid)?.rsp;
        let link = SavedReturn {
            tid,
            #[cfg(target_arch = "x86_64")]
            slot: sp,
            pad,
            real: point.target,
        };
        // The real CALL/BL has executed. Substitute its result before any
        // callee instruction runs, without pushing an extra word or frame.
        #[cfg(target_arch = "x86_64")]
        {
            let slot = sp as ptrace::AddressType;
            if sp.checked_add(8) != Some(caller_sp) || ptrace::read(pid, slot)? as u64 != link.real
            {
                return Ok(false);
            }
            ptrace::write(pid, slot, pad as libc::c_long)?;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut r = ptrace::getregs(pid)?;
            if r.sp != caller_sp || r.regs[30] != link.real {
                return Ok(false);
            }
            r.regs[30] = pad;
            ptrace::setregs(pid, r)?;
        }
        self.trace.redirected = Some(link);
        Ok(true)
    }

    pub(super) fn restore_scratch_return(&mut self, tid: i32) -> Result<bool> {
        let link = self.trace.redirected.expect("active scratch return");
        let hit = matches!(self.trace.threads.get(&tid).and_then(|t|t.stop), Some(Stop::Software {address}) if address == link.pad);
        // An interrupt can also land after RET but before the trap.
        let returned = hit || software::pc(tid)? == link.pad;
        if returned {
            #[cfg(target_arch = "x86_64")]
            {
                link.restore(tid)?;
                software::set_pc(tid, link.real)?;
            }
            #[cfg(target_arch = "aarch64")]
            {
                let pid = Pid::from_raw(tid);
                let mut r = ptrace::getregs(pid)?;
                r.pc = link.real;
                if r.regs[30] == link.pad {
                    r.regs[30] = link.real;
                }
                ptrace::setregs(pid, r)?;
            }
        } else {
            // The return address may be spilled, signed, or copied elsewhere.
            // Keep it executable without modifying any callee state.
            link.disarm(tid)?;
            self.trace.return_sites.insert(link);
            self.scratch.as_mut().unwrap().retain_stop(link.pad);
        }
        if hit {
            self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
        }
        Ok(hit)
    }
}
