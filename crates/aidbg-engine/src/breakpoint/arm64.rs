use super::{HardwareSlots, Kind};
use crate::{Result, error};
use nix::{errno::Errno, libc};

const EXEC: usize = 0x402; // NT_ARM_HW_BREAK
const WATCH: usize = 0x403; // NT_ARM_HW_WATCH
const MAX: usize = 16;

struct Bank {
    words: [u64; 1 + 2 * MAX],
    capacity: usize,
}

impl Bank {
    fn read(tid: i32, note: usize) -> Result<Self> {
        let mut bank = Self {
            words: [0; 1 + 2 * MAX],
            capacity: 0,
        };
        let mut iov = bank.iov(MAX);
        Errno::result(unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                tid,
                note,
                &mut iov as *mut libc::iovec,
            )
        })?;
        bank.capacity = (bank.words[0] & 0xff) as usize;
        if bank.capacity > MAX || iov.iov_len < 8 + 16 * bank.capacity {
            return Err(error("invalid AArch64 hardware debug register bank"));
        }
        Ok(bank)
    }

    fn iov(&mut self, count: usize) -> libc::iovec {
        libc::iovec {
            iov_base: self.words.as_mut_ptr().cast(),
            iov_len: 8 + 16 * count,
        }
    }

    fn program(mut self, tid: i32, note: usize, requested: &[(u64, u64)]) -> Result<()> {
        if requested.len() > self.capacity {
            let kind = if note == EXEC {
                "execution breakpoint"
            } else {
                "watchpoint"
            };
            return Err(error(format!(
                "hardware {kind} slots exhausted ({} available)",
                self.capacity
            )));
        }
        let previous = (0..self.capacity)
            .rfind(|n| self.words[2 + 2 * n] & 1 != 0)
            .map_or(0, |n| n + 1);
        let count = previous.max(requested.len());
        if count == 0 {
            return Ok(());
        }
        for n in 0..count {
            let (addr, ctrl) = requested.get(n).copied().unwrap_or((0, 0));
            self.words[1 + 2 * n] = addr;
            self.words[2 + 2 * n] = ctrl;
        }
        let mut iov = self.iov(count);
        let expected = iov.iov_len;
        Errno::result(unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                tid,
                note,
                &mut iov as *mut libc::iovec,
            )
        })?;
        if iov.iov_len != expected {
            return Err(error("short AArch64 hardware debug register write"));
        }
        Ok(())
    }
}

pub(super) fn program_raw(tid: i32, slots: &HardwareSlots) -> Result<()> {
    let mut exec = Vec::new();
    let mut watch = Vec::new();
    const EL0_ENABLE: u64 = (2 << 1) | 1;
    for &(address, kind) in slots.iter().flatten() {
        match kind {
            Kind::Hardware => {
                if !address.is_multiple_of(4) {
                    return Err(error(
                        "AArch64 hardware execution address must be four-byte aligned",
                    ));
                }
                exec.push((address, EL0_ENABLE | (0xf << 5)));
            }
            Kind::Watch { length, access } => {
                let byte_mask = super::watch_mask(address, length)?;
                let access = match access {
                    super::WatchAccess::Read => 1,
                    super::WatchAccess::Write => 2,
                    super::WatchAccess::ReadWrite => 3,
                };
                watch.push((address & !7, EL0_ENABLE | (access << 3) | (byte_mask << 5)));
            }
            Kind::Software => unreachable!(),
        }
    }
    let exec_bank = Bank::read(tid, EXEC)?;
    let watch_bank = Bank::read(tid, WATCH)?;
    if exec.len() > exec_bank.capacity {
        return Err(error(format!(
            "hardware execution breakpoint slots exhausted ({} available)",
            exec_bank.capacity
        )));
    }
    if watch.len() > watch_bank.capacity {
        return Err(error(format!(
            "hardware watchpoint slots exhausted ({} available)",
            watch_bank.capacity
        )));
    }
    exec_bank.program(tid, EXEC, &exec)?;
    watch_bank.program(tid, WATCH, &watch)
}

pub(super) fn triggered(_: i32) -> Result<u64> {
    Ok(0)
}
pub(super) fn prepare_resume(_: i32, _: bool) -> Result<()> {
    Ok(())
}


pub(super) fn check_execution(tid:i32,sites:&[u64])->Result<usize>{
    let exec=Bank::read(tid,EXEC)?;
    let watch=Bank::read(tid,WATCH)?;
    if (0..watch.capacity).any(|i| watch.words[2+2*i]&1!=0){return Err(error("hardware watchpoint bank occupied"))}
    for i in 0..exec.capacity {
        let enabled=exec.words[2+2*i]&1!=0;
        if enabled!=sites.get(i).is_some() || enabled && exec.words[1+2*i]!=sites[i] {
            return Err(error(format!("thread {tid} debug slot {i} has an unexpected owner or address")))
        }
    }
    Ok(exec.capacity)
}
