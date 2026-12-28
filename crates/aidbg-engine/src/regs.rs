use crate::{Result, error, hex};
use gimli::Register;
use nix::errno::Errno;
use nix::libc;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub struct Registers([Option<u64>; REGISTER_COUNT], Option<u64>);
#[cfg(target_arch="x86_64")]
const REGISTER_COUNT:usize=33;
#[cfg(target_arch="aarch64")]
const REGISTER_COUNT:usize=65;
fn slot(r:Register)->usize {
    #[cfg(target_arch="aarch64")]
    if (64..96).contains(&r.0) { return 33+usize::from(r.0-64); }
    if r.0<33 {usize::from(r.0)} else {REGISTER_COUNT}
}

pub(crate) const NT_ARM_PAC_MASK: u32 = 0x406;

impl Registers {
    /// Only return values actually recovered by CFI. In particular a
    /// missing caller-saved register is not the current thread's register.
    pub(crate) fn unwound(&self,pc:u64)->ApiRegisters {
        #[cfg(target_arch="x86_64")]
        let names=&["rax","rdx","rcx","rbx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip"];
        #[cfg(target_arch="aarch64")]
        let names=&API_REGISTERS[..33].iter().map(|(name,_)|*name).collect::<Vec<_>>();
        names.iter().enumerate().filter_map(|(i,&name)|{
            let reg=Register(i as u16);
            let word=if reg==PC{pc}else{self.get(reg).ok()?};
            Some((name.to_string(),ApiRegister::Word(aidbg_model::VAddr(word))))
        }).collect()
    }
    pub fn empty() -> Self {
        Self([None; REGISTER_COUNT], None)
    }

    pub(crate) fn instruction_pac_mask(&self) -> u64 {
        self.1.unwrap_or_default()
    }

    pub(crate) fn set_instruction_pac_mask(&mut self, mask: u64) {
        self.1 = Some(mask);
    }

    pub fn get(&self, r: Register) -> Result<u64> {
        self.0
            .get(slot(r))
            .copied()
            .flatten()
            .ok_or_else(|| error(format!("DWARF register {} unavailable", r.0)))
    }

    // DWARF scalar floating-point locations refer to the low lane of a
    // vector register. Wider pieces still need a complete location.
    pub(crate) fn read_float_lanes(&mut self,tid:i32)->Result<()> {
        let bytes=fp_bytes(tid)?;
        #[cfg(target_arch="x86_64")]
        let (first,count,start)=(17,16,160);
        #[cfg(target_arch="aarch64")]
        let (first,count,start)=(64,32,0);
        for index in 0..count {
            let offset=start+16*index;
            let data=bytes.get(offset..offset+8).ok_or("truncated floating-point register set")?;
            self.set(Register(first+index as u16),Some(u64::from_le_bytes(data.try_into()?)));
        }
        Ok(())
    }

    pub fn set(&mut self, r: Register, value: Option<u64>) {
        if let Some(slot) = self.0.get_mut(slot(r)) {
            *slot = value;
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub const ARCH: &str = "x86_64";
#[cfg(target_arch = "x86_64")]
pub const PC: Register = gimli::X86_64::RA;
#[cfg(target_arch = "x86_64")]
pub const SP: Register = gimli::X86_64::RSP;
#[cfg(target_arch = "x86_64")]
pub const FP: Register = gimli::X86_64::RBP;

#[cfg(target_arch = "aarch64")]
pub const ARCH: &str = "aarch64";
#[cfg(target_arch = "aarch64")]
pub const PC: Register = gimli::AArch64::PC;
#[cfg(target_arch = "aarch64")]
pub const SP: Register = gimli::AArch64::SP;
#[cfg(target_arch = "aarch64")]
pub const FP: Register = gimli::AArch64::X29;

fn regset<const N: usize>(tid: i32, note: usize) -> Result<[u64; N]> {
    let mut words = [0; N];
    let size = size_of_val(&words);
    let mut iov = libc::iovec {
        iov_base: words.as_mut_ptr().cast(),
        iov_len: size,
    };
    // The kernel writes only to the writable initialized iovec and buffer.
    // Checking the returned length also handles a tracee with a different ABI.
    let ret = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            tid,
            note,
            &mut iov as *mut libc::iovec,
        )
    };
    Errno::result(ret)?;
    if iov.iov_len != size {
        return Err(error(format!(
            "register set {note:#x} size {}, expected {size}",
            iov.iov_len
        )));
    }
    Ok(words)
}

pub(crate) fn pc_sp(tid: i32) -> Result<(u64, u64)> {
    let raw = nix::sys::ptrace::getregs(nix::unistd::Pid::from_raw(tid))?;
    #[cfg(target_arch = "x86_64")]
    return Ok((raw.rip, raw.rsp));
    #[cfg(target_arch = "aarch64")]
    return Ok((raw.pc, raw.sp));
}

pub struct Snapshot {
    pub general: BTreeMap<String, String>,
    pub stack: Registers,
}

#[cfg(target_arch = "x86_64")]
pub fn read(tid: i32) -> Result<Snapshot> {
    let raw = regset::<27>(tid, 1)?;
    let names = [
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx",
        "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base", "gs_base", "ds",
        "es", "fs", "gs",
    ];
    let dwarf_order = [10, 12, 11, 5, 13, 14, 4, 19, 9, 8, 7, 6, 3, 2, 1, 0, 16];
    let mut stack = Registers::empty();
    for (slot, idx) in stack.0.iter_mut().zip(dwarf_order) {
        *slot = Some(raw[idx]);
    }
    Ok(Snapshot {
        general: names
            .into_iter()
            .zip(raw)
            .map(|(name, value)| (name.to_owned(), hex(value)))
            .collect(),
        stack,
    })
}

#[cfg(target_arch = "aarch64")]
pub fn read(tid: i32) -> Result<Snapshot> {
    let raw = regset::<34>(tid, 1)?;
    let mut names: Vec<_> = (0..31).map(|n| format!("x{n}")).collect();
    names.extend(["sp".into(), "pc".into(), "pstate".into()]);
    let mut stack = Registers::empty();
    // NT_ARM_PAC_MASK is unavailable on hardware without address authentication.
    if let Ok([_, instruction]) = regset::<2>(tid, NT_ARM_PAC_MASK as usize) {
        stack.set_instruction_pac_mask(instruction);
    }
    for (slot, value) in stack.0.iter_mut().take(33).zip(raw) {
        *slot = Some(value);
    }
    Ok(Snapshot {
        general: names
            .into_iter()
            .zip(raw)
            .map(|(name, value)| (name, hex(value)))
            .collect(),
        stack,
    })
}

#[cfg(target_arch = "x86_64")]
const API_REGISTERS: &[(&str, usize)] = &[
    ("rax", 10),
    ("rbx", 5),
    ("rcx", 11),
    ("rdx", 12),
    ("rsi", 13),
    ("rdi", 14),
    ("rbp", 4),
    ("rsp", 19),
    ("r8", 9),
    ("r9", 8),
    ("r10", 7),
    ("r11", 6),
    ("r12", 3),
    ("r13", 2),
    ("r14", 1),
    ("r15", 0),
    ("rip", 16),
    ("rflags", 18),
    ("fs_base", 21),
    ("gs_base", 22),
];

#[cfg(target_arch = "aarch64")]
const API_REGISTERS: &[(&str, usize)] = &[
    ("x0", 0),
    ("x1", 1),
    ("x2", 2),
    ("x3", 3),
    ("x4", 4),
    ("x5", 5),
    ("x6", 6),
    ("x7", 7),
    ("x8", 8),
    ("x9", 9),
    ("x10", 10),
    ("x11", 11),
    ("x12", 12),
    ("x13", 13),
    ("x14", 14),
    ("x15", 15),
    ("x16", 16),
    ("x17", 17),
    ("x18", 18),
    ("x19", 19),
    ("x20", 20),
    ("x21", 21),
    ("x22", 22),
    ("x23", 23),
    ("x24", 24),
    ("x25", 25),
    ("x26", 26),
    ("x27", 27),
    ("x28", 28),
    ("x29", 29),
    ("x30", 30),
    ("sp", 31),
    ("pc", 32),
    ("cpsr", 33),
];

/// Resolve register slices before requesting a stop. The register snapshot
/// always contains the full-width word. The C result is zero extended.
pub struct IntegerPart {
    pub name:&'static str,
    shift:u8,
    width:u8,
}
impl IntegerPart {
    pub fn extract(&self,word:u64)->u64{(word>>self.shift) & (u64::MAX>>(64-self.width))}
}
pub fn integer_part(name:&str)->Option<IntegerPart> {
    let name=name.strip_prefix('$').unwrap_or(name);
    #[cfg(target_arch="x86_64")]
    {
        for (word,dword,half,lo,hi) in [
            ("rax","eax","ax","al","ah"),("rbx","ebx","bx","bl","bh"),
            ("rcx","ecx","cx","cl","ch"),("rdx","edx","dx","dl","dh"),
            ("rdi","edi","di","dil",""),("rsi","esi","si","sil",""),
            ("rbp","ebp","bp","bpl",""),("rsp","esp","","spl",""),
            ("rip","eip","ip","",""),("rflags","eflags","flags","",""),
        ]{
            if name.is_empty(){return None}
            let (shift,width)=if name==dword{(0,32)}else if name==half{(0,16)}
                else if name==lo{(0,8)}else if name==hi{(8,8)}else{continue};
            return Some(IntegerPart{name:word,shift,width})
        }
        for (suffix,width) in [('d',32),('w',16),('b',8)]{
            if let Some(base)=name.strip_suffix(suffix) && let Some(&(key,_))=API_REGISTERS[8..16].iter().find(|&&(k,_)|k==base){
                return Some(IntegerPart{name:key,shift:0,width})
            }
        }
    }
    #[cfg(target_arch="x86_64")]
    let name=match name {"pc"=>"rip","sp"=>"rsp","fp"=>"rbp",n=>n};
    #[cfg(target_arch="aarch64")]
    if let Some(n)=name.strip_prefix('w'){
        let key=if n=="sp"{"sp"}else{API_REGISTERS.iter().find(|&&(key,_)|key.strip_prefix('x')==Some(n))?.0};
        return Some(IntegerPart{name:key,shift:0,width:32})
    }
    #[cfg(target_arch="aarch64")]
    let name=match name {"lr"=>"x30","fp"=>"x29","pstate"=>"cpsr",n=>n};
    API_REGISTERS.iter().find_map(|&(key,_)|(name==key).then_some(IntegerPart{name:key,shift:0,width:64}))
}

#[test]
fn c_register_parts(){
    let read=|name|integer_part(name).unwrap().extract(0x88776655_44332211);
    assert_eq!(read("$pc"),0x88776655_44332211);
    assert!(integer_part("").is_none() && integer_part("bad").is_none());
    #[cfg(target_arch="x86_64")]
    {
        for name in ["edi","$eax","r15d"] {assert_eq!(read(name),0x44332211)}
        assert_eq!(read("ah"),0x22);
        assert_eq!(read("r9w"),0x2211);
        assert!(integer_part("r16b").is_none());
    }
    #[cfg(target_arch="aarch64")]
    {
        for name in ["w0","$w30","wsp"]{assert_eq!(read(name),0x44332211)}
        assert!(integer_part("w31").is_none());
    }
}

pub(crate) fn general_from_bytes(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    API_REGISTERS
        .iter()
        .map(|&(name, index)| {
            let word = raw
                .get(index * 8..index * 8 + 8)
                .ok_or_else(|| error("truncated register data"))?;
            Ok((name.to_owned(), hex(u64::from_le_bytes(word.try_into()?))))
        })
        .collect()
}

pub(crate) fn api_general(mut general: BTreeMap<String, String>) -> Result<ApiRegisters> {
    #[cfg(target_arch = "x86_64")]
    general.insert("rflags".into(), general["eflags"].clone());
    #[cfg(target_arch = "aarch64")]
    general.insert("cpsr".into(), general["pstate"].clone());
    general.retain(|name, _| API_REGISTERS.iter().any(|(key, _)| key == name));
    words(&general)
}

pub(crate) fn api_read(tid: i32, full: bool) -> Result<ApiRegisters> {
    let mut value = api_general(read(tid)?.general)?;
    if full {
        add_vectors(&mut value, &fp_bytes(tid)?)?;
    }
    Ok(value)
}

fn fp_bytes(tid: i32) -> Result<Vec<u8>> {
    #[cfg(target_arch = "x86_64")]
    let raw = regset::<64>(tid, 2)?.to_vec();
    #[cfg(target_arch = "aarch64")]
    let raw = regset::<66>(tid, 2)?.to_vec();
    Ok(raw.into_iter().flat_map(u64::to_le_bytes).collect())
}

pub(crate) fn add_vectors(value: &mut ApiRegisters, raw: &[u8]) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let (prefix, count, offset) = ("xmm", 16, 160);
    #[cfg(target_arch = "aarch64")]
    let (prefix, count, offset) = ("v", 32, 0);
    for i in 0..count {
        let start = offset + 16 * i;
        let bytes = raw
            .get(start..start + 16)
            .ok_or_else(|| error("truncated vector registers"))?;
        value.insert(
            format!("{prefix}{i}"),
            ApiRegister::Vector(aidbg_model::Bytes(bytes.to_vec())),
        );
    }
    #[cfg(target_arch = "aarch64")]
    for (name, start) in [("fpsr", 512), ("fpcr", 516)] {
        let word = raw
            .get(start..start + 4)
            .ok_or_else(|| error("truncated floating-point status"))?;
        value.insert(
            name.into(),
            ApiRegister::Number(u32::from_le_bytes(word.try_into()?)),
        );
    }
    Ok(())
}

fn set_regset<T>(tid: i32, note: usize, raw: &mut [T]) -> Result<()> {
    let mut iov = libc::iovec {
        iov_base: raw.as_mut_ptr().cast(),
        iov_len: size_of_val(raw),
    };
    Errno::result(unsafe { libc::ptrace(libc::PTRACE_SETREGSET as _, tid, note, &mut iov) })?;
    Ok(())
}

pub(crate) fn api_write(tid: i32, values: &ApiRegisters) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let mut raw = regset::<27>(tid, 1)?;
    #[cfg(target_arch = "aarch64")]
    let mut raw = regset::<34>(tid, 1)?;
    let mut fp = None;
    let mut general = false;
    for (name, value) in values {
        if let Some(&(_, index)) = API_REGISTERS.iter().find(|(key, _)| key == name) {
            let ApiRegister::Word(address) = value else {
                return Err(error("expected a 64-bit register value"));
            };
            raw[index] = address.0;
            general = true;
            continue;
        }
        if fp.is_none() {
            fp = Some(fp_bytes(tid)?);
        }
        let fp = fp.as_mut().unwrap();
        #[cfg(target_arch = "x86_64")]
        let (prefix, count, offset) = ("xmm", 16, 160);
        #[cfg(target_arch = "aarch64")]
        let (prefix, count, offset) = ("v", 32, 0);
        #[cfg(target_arch = "aarch64")]
        if let Some(start) = [("fpsr", 512), ("fpcr", 516)]
            .into_iter()
            .find_map(|(key, index)| (key == name).then_some(index))
        {
            let ApiRegister::Number(n) = value else {
                return Err(error("expected 32-bit register"));
            };
            fp.get_mut(start..start + 4)
                .ok_or_else(|| error("short vector registers"))?
                .copy_from_slice(&n.to_le_bytes());
            continue;
        }
        let slot = name
            .strip_prefix(prefix)
            .and_then(|suffix| suffix.parse::<usize>().ok())
            .filter(|index| *index < count)
            .ok_or_else(|| error(format!("unknown register {name}")))?;
        let ApiRegister::Vector(bytes) = value else {
            return Err(error("expected register bytes"));
        };
        let bytes: [u8; 16] = bytes.0.as_slice().try_into()?;
        let start = offset + slot * 16;
        fp.get_mut(start..start + 16)
            .ok_or_else(|| error("short vector registers"))?
            .copy_from_slice(&bytes);
    }
    if let Some(mut fp) = fp {
        set_regset(tid, 2, &mut fp)?;
    }
    if general {
        set_regset(tid, 1, &mut raw)?;
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
const VECTOR_NOTE: usize = 0x202; // NT_X86_XSTATE
#[cfg(target_arch = "aarch64")]
const VECTOR_NOTE: usize = 2; // NT_FPREGSET
fn vector_regset(request: libc::c_uint, tid: i32, note: usize, data: &mut [u8]) -> Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    Errno::result(unsafe { libc::ptrace(request as _, tid, note, &mut iov as *mut libc::iovec) })?;
    Ok(iov.iov_len)
}

pub(crate) fn read_vectors(tid: i32) -> Result<Vec<u8>> {
    let mut data = vec![0; 65_536];
    let len = vector_regset(libc::PTRACE_GETREGSET as _, tid, VECTOR_NOTE, &mut data)?;
    #[cfg(target_arch = "x86_64")]
    let valid = (576..=data.len()).contains(&len);
    #[cfg(target_arch = "aarch64")]
    let valid = len == 528;
    if !valid {
        return Err(error("unsupported vector register layout"));
    }
    data.truncate(len);
    Ok(data)
}

pub(crate) fn set_vectors(tid: i32, data: &mut [u8]) -> Result<()> {
    let len = vector_regset(libc::PTRACE_SETREGSET as _, tid, VECTOR_NOTE, data)?;
    if len != data.len() {
        return Err(error("short vector register restore"));
    }
    Ok(())
}

use crate::script::session::target::api::{Register as ApiRegister, Registers as ApiRegisters};
pub(crate) fn words(general: &BTreeMap<String, String>) -> Result<ApiRegisters> {
    general
        .iter()
        .map(|(key, v)| {
            Ok((
                key.clone(),
                ApiRegister::Word(aidbg_model::VAddr::parse_hex_or_dec(v)?),
            ))
        })
        .collect()
}
