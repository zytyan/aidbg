use crate::{Result, error};

#[cfg(target_arch = "x86_64")]
const SLOTS: usize = 4;
#[cfg(target_arch = "aarch64")]
const SLOTS: usize = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hardware,
    Software,
    Watch { length: usize, access: WatchAccess },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchAccess {
    Read,
    Write,
    ReadWrite,
}
impl WatchAccess {
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read_write",
        }
    }
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Hardware => "hardware_execution",
            Self::Software => "software_execution",
            Self::Watch {
                access: WatchAccess::Read,
                ..
            } => "hardware_read",
            Self::Watch {
                access: WatchAccess::Write,
                ..
            } => "hardware_write",
            Self::Watch {
                access: WatchAccess::ReadWrite,
                ..
            } => "hardware_read_write",
        }
    }
}

type HardwareSlots = [Option<(u64, Kind)>; SLOTS];

pub(crate) fn session_program(tid: i32, slots: &[Option<(u64, Kind)>]) -> Result<()> {
    let mut hardware = [None; SLOTS];
    if slots.len() > hardware.len() {
        return Err(error("hardware breakpoint slots exhausted"));
    }
    hardware[..slots.len()].copy_from_slice(slots);
    hardware::program_raw(tid, &hardware)
}

pub(crate) fn session_prepare_resume(tid: i32, execution: bool) -> Result<()> {
    hardware::prepare_resume(tid, execution)
}

pub(crate) fn triggered(tid: i32) -> Result<u64> {
    hardware::triggered(tid)
}

pub(crate) fn disarm(tid: i32) -> Result<()> {
    hardware::program_raw(tid, &[None; SLOTS])
}

#[cfg(target_arch = "x86_64")]
mod hardware {
    use super::{HardwareSlots, Kind};
    use crate::Result;
    use nix::{errno::Errno, libc, sys::ptrace, unistd::Pid};

    fn debug_offset(index: usize) -> usize {
        std::mem::offset_of!(libc::user, u_debugreg) + index * size_of::<u64>()
    }

    fn debug_register(tid: i32, index: usize, value: u64) -> Result<()> {
        Errno::result(unsafe {
            libc::ptrace(libc::PTRACE_POKEUSER, tid, debug_offset(index), value)
        })?;
        Ok(())
    }

    pub(super) fn triggered(tid: i32) -> Result<u64> {
        // The low four status bits identify the triggered debug registers.
        Ok(
            ptrace::read_user(Pid::from_raw(tid), debug_offset(6) as ptrace::AddressType)? as u64
                & 0xf,
        )
    }

    pub(super) fn program_raw(tid: i32, slots: &HardwareSlots) -> Result<()> {
        debug_register(tid, 7, 0)?;
        let mut control = 0;
        for (index, slot) in slots.iter().enumerate() {
            if let Some((address, kind)) = *slot {
                debug_register(tid, index, address)?;
                control |= 1 << (2 * index); // Local enable.
                if let Kind::Watch { length, access } = kind {
                    let width = match length {
                        1 => 0,
                        2 => 1,
                        4 => 3,
                        8 => 2,
                        _ => unreachable!(),
                    };
                    control |= ((if access == super::WatchAccess::ReadWrite {
                        3
                    } else {
                        1
                    }) | (width << 2))
                        << (16 + 4 * index);
                }
            }
        }
        debug_register(tid, 6, 0xffff_0ff0)?;
        debug_register(tid, 7, control)
    }

    pub(super) fn prepare_resume(tid: i32, execution: bool) -> Result<()> {
        debug_register(tid, 6, 0xffff_0ff0)?;
        if execution {
            let pid = Pid::from_raw(tid);
            let mut regs = ptrace::getregs(pid)?;
            // RF suppresses the execution breakpoint for the retried instruction.
            regs.eflags |= 1 << 16;
            ptrace::setregs(pid, regs)?;
        }
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
#[path = "breakpoint/arm64.rs"]
mod hardware;
