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

fn hardware_layout(slots:&[Option<(u64,Kind)>])->Result<HardwareSlots>{
    let mut hardware = [None; SLOTS];
    if slots.len() > hardware.len() {
        return Err(error("hardware breakpoint slots exhausted"));
    }
    for &(address, kind) in slots.iter().flatten() {
        match kind {
            Kind::Software => return Err(error("software breakpoint in hardware slot")),
            Kind::Hardware if cfg!(target_arch = "aarch64") && address % 4 != 0 => {
                return Err(error("unaligned execute breakpoint"));
            }
            Kind::Watch { length, access }
                if !matches!(length, 1 | 2 | 4 | 8)
                    || address % length as u64 != 0
                    || cfg!(target_arch = "x86_64") && access == WatchAccess::Read =>
            {
                return Err(error("invalid hardware watchpoint"));
            }
            _ => {}
        }
    }
    hardware[..slots.len()].copy_from_slice(slots);
    Ok(hardware)
}

pub(crate) fn session_program(tid: i32, slots: &[Option<(u64, Kind)>]) -> Result<()> {
    hardware::program_raw(tid,&hardware_layout(slots)?)
}

/// Before publishing a group check both capacity and existing ownership.
/// Afterwards verify the exact addresses, widths and access modes written.
pub(crate) fn check_bank(tid:i32,sites:&[(u64,Kind)],installed:bool)->Result<()>{
    let slots:Vec<_>=sites.iter().copied().map(Some).collect();
    if sites.len()>SLOTS{return Err(error(format!("C_SLOTS: thread {tid} has {SLOTS} shared hardware slots for {} requested sites. Use fewer sites or explicitly choose aidbg_breakpoint(location, software) for code.",sites.len())))}
    hardware::check_bank(tid,&hardware_layout(&slots)?,installed)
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

    fn mode(kind:Kind)->u64 {
        let Kind::Watch{length,access}=kind else{return 0};
        let width=match length{1=>0,2=>1,4=>3,8=>2,_=>unreachable!()};
        (if access==super::WatchAccess::ReadWrite{3}else{1}) | (width<<2)
    }

    pub(super) fn check_bank(tid:i32,sites:&HardwareSlots,installed:bool)->Result<()>{

        let pid=Pid::from_raw(tid);
        let control=ptrace::read_user(pid,debug_offset(7) as ptrace::AddressType)? as u64;
        for (slot,site) in sites.iter().enumerate() {
            let active=control>>(slot*2)&3;
            let mismatch=if installed && let Some((address,kind))=*site{
                active!=1 || control>>(16+slot*4)&15!=mode(kind) ||
                    ptrace::read_user(pid,debug_offset(slot) as ptrace::AddressType)? as u64!=address
            }else{active!=0};
            if mismatch {return Err(crate::error(format!("thread {tid} debug slot {slot} has an unexpected owner or address")))}
        }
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
        // POKEUSER(DR7) reconfigures the kernel's perf events. Only disable
        // occupied slots before editing them, and disable an empty bank once.
        let pid = Pid::from_raw(tid);
        if slots.iter().all(Option::is_none) {
            debug_register(tid, 7, 0)?;
            return debug_register(tid, 6, 0xffff_0ff0);
        }
        if ptrace::read_user(pid, debug_offset(7) as ptrace::AddressType)? & 0xff != 0 {
            debug_register(tid, 7, 0)?;
        }
        let mut control = 0;
        for (index, slot) in slots.iter().enumerate() {
            if let Some((address, kind)) = *slot {
                if address == 0 || ptrace::read_user(pid, debug_offset(index) as ptrace::AddressType)? as u64 != address {
                    debug_register(tid, index, address)?;
                }
                control |= 1 << (2 * index); // Local enable.
                control |= mode(kind) << (16 + 4 * index);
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

#[test]
fn bad_slots_fail_before_ptrace() {
    for length in [0, 3, 8] {
        let kind = Kind::Watch {
            length,
            access: WatchAccess::Write,
        };
        assert_eq!(
            session_program(-1, &[Some((1, kind))])
                .unwrap_err()
                .to_string(),
            "invalid hardware watchpoint"
        );
    }
    assert_eq!(
        session_program(-1, &[None; SLOTS + 1])
            .unwrap_err()
            .to_string(),
        "hardware breakpoint slots exhausted"
    );
}

#[cfg(any(target_arch = "aarch64", test))]
fn watch_mask(address: u64, length: usize) -> Result<u64> {
    let offset = (address & 7) as usize;
    if !(1..=8).contains(&length) || offset + length > 8 {
        return Err(error("invalid AArch64 watchpoint byte range"));
    }
    Ok(((1u64 << length) - 1) << offset)
}
#[test]
fn arm_watch_mask_bounds() {
    assert_eq!(watch_mask(8, 8).unwrap(), 255);
    assert_eq!(watch_mask(15, 1).unwrap(), 128);
    for (address, len) in [(0, 0), (0, 9), (0, usize::MAX), (7, 2), (1, 8)] {
        assert!(watch_mask(address, len).is_err());
    }
}
