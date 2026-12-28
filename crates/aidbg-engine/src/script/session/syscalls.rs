use crate::{Result, error};
use nix::{errno::Errno, libc};
use std::{collections::BTreeMap, sync::OnceLock};

#[derive(Clone, Copy)]
pub struct Catch {
    id: u64,
    entry: bool,
    exit: bool,
}

impl Catch {
    pub fn parse(args: &super::target::api::CatchSyscallArgs) -> Result<Self> {
        let id = args
            .catch_id
            .ok_or_else(|| error("expected syscall catch ID"))?;
        let (entry, exit) = match args.phase.as_deref() {
            Some("entry") => (true, false),
            Some("exit") => (false, true),
            Some("both") => (true, true),
            _ => return Err(error("expected entry, exit, or both")),
        };
        Ok(Self { id, entry, exit })
    }
}

pub struct Entry {
    number: u64,
    arch: u32,
    args: [u64; 6],
    pathname: Option<String>,
}

/// Per-observation pairs, including an explicit marker for filtered entries.
/// A thread first observed on exit has no reliable number or arguments.
#[derive(Default)]
pub(super) struct Selected {
    entries:BTreeMap<i32,(u64,Option<Entry>)>,
    pub unpaired:u64,
}
impl Selected {
    pub fn observe(&mut self,tid:i32,identity:u64,owner:u32,filters:&BTreeMap<u64,u8>)->Result<Option<StopEvent>>{
        let (info,len)=syscall_info(tid)?;
        let key=|number|filters.get(&number).copied().unwrap_or(0);
        match info.op{
            1 if len>=80=>{
                let phase=key(info.data[0]);
                let entry=(phase!=0).then(||read_entry(tid,&info));
                let row=entry.as_ref().and_then(|e|self.row(tid,owner,e,None,phase));
                if self.entries.insert(tid,(identity,entry)).is_some(){self.unpaired+=1;}
                Ok(row)
            }
            2 if len>=33=>{
                let Some((_,entry))=self.entries.remove(&tid).filter(|(i,_)|*i==identity) else{
                    self.unpaired+=1;
                    return Ok(None)
                };
                let result=Some((info.data[0] as i64,info.data[1].to_ne_bytes()[0]!=0));
                Ok(entry.as_ref().and_then(|e|self.row(tid,owner,e,result,key(e.number))))
            }
            _=>Err(error("C_SYSCALL: kernel did not identify a syscall entry or exit")),
        }
    }
    fn row(&self,tid:i32,owner:u32,entry:&Entry,result:Option<(i64,bool)>,phase:u8)->Option<StopEvent>{
        let catch=Catch{id:owner.into(),entry:phase&1!=0,exit:phase&2!=0};
        rows(tid,entry,result,[Some(&catch),None]).pop()
    }
    pub fn pending(&self,filters:&BTreeMap<u64,u8>)->u64{
        self.entries.values().filter(|(_,e)|e.as_ref().is_some_and(|e|filters[&e.number]&2!=0)).count() as u64
    }
}

// Linux UAPI for PTRACE_GET_SYSCALL_INFO. libc exposes this only for glibc.
#[repr(C)]
#[derive(Default)]
struct SyscallInfo {
    op: u8,
    reserved: [u8; 3],
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    data: [u64; 8],
}

fn syscall_info(tid: i32) -> nix::Result<(SyscallInfo, usize)> {
    const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
    let mut info = SyscallInfo::default();
    let length = Errno::result(unsafe {
        libc::ptrace(
            PTRACE_GET_SYSCALL_INFO as _,
            tid,
            std::mem::size_of_val(&info),
            &mut info,
        )
    })?;
    Ok((info, length as usize))
}

pub(super) fn is_entry(tid: i32) -> Result<bool> {
    let (info, length) = syscall_info(tid)?;
    match info.op {
        1 if length >= 80 => Ok(true),
        2 if length >= 33 => Ok(false),
        _ => Err(error("unexpected syscall stop during step")),
    }
}

pub fn verify_supported(tid: i32) -> Result<()> {
    match syscall_info(tid) {
        Ok(_) => Ok(()),
        Err(Errno::EIO | Errno::EINVAL) => Err(crate::unsupported(
            "syscall capture requires Linux PTRACE_GET_SYSCALL_INFO",
        )),
        Err(err) => Err(err.into()),
    }
}

// Leave requested stops intact for normal event dispatch. Exit-only catches
// still need the number, arguments and pathname from the preceding entry.
pub fn consume_filtered_stop(
    tid: i32,
    entries: &mut BTreeMap<i32, Entry>,
    catches: [Option<&Catch>; 2],
) -> Result<bool> {
    let (info, length) = syscall_info(tid)?;
    match info.op {
        1 if length >= 80 => {
            if catches.into_iter().flatten().any(|c| c.entry) {
                return Ok(false);
            }
            entries.insert(tid, read_entry(tid, &info));
        }
        2 if length >= 33 => {
            if entries.contains_key(&tid) && catches.into_iter().flatten().any(|c| c.exit) {
                return Ok(false);
            }
            entries.remove(&tid);
        }
        _ => return Err(error("unexpected syscall stop during step")),
    }
    Ok(true)
}

fn read_entry(tid: i32, info: &SyscallInfo) -> Entry {
    let number = info.data[0];
    let args: [u64; 6] = info.data[1..7].try_into().unwrap();
    let pathname = native_signature(info.arch, number)
        .and_then(|entry| {
            entry.parameters.iter().position(|parameter| {
                parameter.is_some_and(|(name, _)| matches!(name, "pathname" | "filename" | "path"))
            })
        })
        .and_then(|index| read_pathname(tid, args[index]));
    Entry {
        number,
        arch: info.arch,
        args,
        pathname,
    }
}

pub fn read_stop(
    tid: i32,
    entries: &mut BTreeMap<i32, Entry>,
    catches: [Option<&Catch>; 2],
) -> Result<Vec<StopEvent>> {
    if catches.iter().all(Option::is_none) {
        return Ok(Vec::new());
    }
    let (info, length) = match syscall_info(tid) {
        Err(Errno::ESRCH) => return Ok(Vec::new()),
        result => result?,
    };
    match info.op {
        1 if length >= 80 => {
            let entry = read_entry(tid, &info);
            let result = rows(tid, &entry, None, catches);
            entries.insert(tid, entry);
            Ok(result)
        }
        2 if length >= 33 => {
            let Some(entry) = entries.remove(&tid) else {
                return Ok(Vec::new());
            };
            let value = info.data[0] as i64;
            let failed = info.data[1].to_ne_bytes()[0] != 0;
            Ok(rows(tid, &entry, Some((value, failed)), catches))
        }
        _ => Ok(Vec::new()),
    }
}

fn read_pathname(tid: i32, address: u64) -> Option<String> {
    if address == 0 {
        return None;
    }
    let mut bytes = [0; 4096];
    let len = crate::trace::read_process_prefix(tid, address, &mut bytes, || true).ok()?;
    let end = bytes[..len].iter().position(|&byte| byte == 0)?;
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn rows(
    tid: i32,
    entry: &Entry,
    result: Option<(i64, bool)>,
    catches: [Option<&Catch>; 2],
) -> Vec<StopEvent> {
    let signature = native_signature(entry.arch, entry.number);
    catches
        .into_iter()
        .flatten()
        .filter(|catch| {
            if result.is_some() {
                catch.exit
            } else {
                catch.entry
            }
        })
        .map(|catch| StopEvent {
            kind: "syscall".into(),
            reason: Some("syscall".into()),
            tid: Some(tid),
            paused: Some(true),
            catch_id: Some(catch.id),
            phase: Some(if result.is_some() { "exit" } else { "entry" }.into()),
            number: Some(entry.number),
            abi: Some(entry.arch),
            name: signature.map(|e| e.name.into()),
            parameter_names: signature.map(|e| {
                e.parameters
                    .iter()
                    .flatten()
                    .filter(|(name, _)| !name.is_empty())
                    .map(|(name, _)| name.to_string())
                    .collect()
            }),
            parameters: signature.map(Signature::parameter_slots),
            args: Some(entry.args.map(aidbg_model::VAddr)),
            pathname: entry.pathname.clone(),
            result: result.map(|(n, _)| n),
            failed: result.map(|(_, failed)| failed),
            ..Default::default()
        })
        .collect()
}

const X86_64: u32 = 0xc000_003e;
const AARCH64: u32 = 0xc000_00b7;

pub(super) struct Signature {
    id: u64,
    pub(super) name: &'static str,
    pub(super) parameters: [Option<(&'static str, &'static str)>; 6],
}

impl Signature {
    fn parameter_slots(&self) -> [Option<Parameter>; 6] {
        self.parameters.map(|p| {
            p.map(|(n, t)| Parameter {
                name: (!n.is_empty()).then(|| n.into()),
                r#type: (!t.is_empty()).then(|| t.into()),
            })
        })
    }
}

fn parse_table(table: &'static str) -> Vec<Signature> {
    table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.split('\t');
            let id = fields.next().unwrap().parse().unwrap();
            let name = fields.next().unwrap();
            let parameters = std::array::from_fn(|_| {
                fields.next().map(|field| {
                    if field == "?" {
                        ("", "")
                    } else {
                        field.split_once(':').unwrap()
                    }
                })
            });
            assert!(fields.next().is_none());
            Signature {
                id,
                name,
                parameters,
            }
        })
        .collect()
}

fn table(arch: u32) -> Option<&'static [Signature]> {
    static X86: OnceLock<Vec<Signature>> = OnceLock::new();
    static ARM: OnceLock<Vec<Signature>> = OnceLock::new();
    match arch {
        X86_64 => Some(X86.get_or_init(|| parse_table(include_str!("syscalls-x86_64.tsv")))),
        AARCH64 => Some(ARM.get_or_init(|| parse_table(include_str!("syscalls-aarch64.tsv")))),
        _ => None,
    }
}

fn native_signature(arch: u32, number: u64) -> Option<&'static Signature> {
    let table = table(arch)?;
    table
        .binary_search_by_key(&number, |entry| entry.id)
        .ok()
        .map(|index| &table[index])
}

pub(super) fn lookup(number: u64) -> Option<&'static Signature> {
    let arch = if crate::regs::ARCH == "x86_64" { X86_64 } else { AARCH64 };
    native_signature(arch, number)
}

use aidbg_model::session::{Parameter, StopEvent};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_tables_preserve_ids_and_register_order() {
        for (arch, read, openat, mmap, clone, tls) in
            [(X86_64, 0, 257, 9, 56, 4), (AARCH64, 63, 56, 222, 220, 3)]
        {
            let rows = table(arch).unwrap();
            assert!(rows.len() > 300);
            assert!(rows.windows(2).all(|rows| rows[0].id < rows[1].id));
            assert_eq!(native_signature(arch, read).unwrap().name, "read");
            assert_eq!(native_signature(arch, openat).unwrap().name, "openat");
            assert_eq!(
                native_signature(arch, mmap).unwrap().parameters.map(|slot| slot.unwrap().0),
                ["addr", "length", "prot", "flags", "fd", "offset"]
            );
            assert_eq!(
                native_signature(arch, clone).unwrap().parameters[tls]
                    .unwrap()
                    .0,
                "tls"
            );
            assert!(native_signature(arch, 9999).is_none());
        }
    }
}
