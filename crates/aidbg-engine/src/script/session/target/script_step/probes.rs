//! Locate runtime transfers without executing code in the inferior.
//! Only consume register operands from known SDT providers. Never evaluate
//! arbitrary expressions from an object file or guess an encoded jmp_buf.
use super::*;
use crate::elf_file::ElfObject;
use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probe {
    Unwind(gimli::Register),
    Longjmp(gimli::Register),
    // Verified branch after glibc has restored the stack and decoded the PC.
    JumpInstruction,
    // Both longjmp entry points may call the same unwind helper before
    // restoring registers. Use it to defer patching the actual branches.
    JumpAfter(u64),
    ThreadExit,
}

type Sites = BTreeMap<u64, Probe>;
type ImageKey = (modules::Backing, Vec<(u64,u64,u64)>);

#[derive(Default)]
pub(crate) struct RuntimeProbes {
    images: BTreeMap<ImageKey, Sites>,
}

impl RuntimeProbes {
    pub(super) fn discover(&mut self, root: &Path, pc:u64, deadline: Instant) -> Result<Sites> {
        let exe = std::fs::metadata(root.join("exe")).ok();
        let mut active = BTreeMap::new();
        let mut sites = Sites::new();
        for module in modules::read(root)? {
            if Instant::now() >= deadline { return Err(error("runtime probe lookup timed out")); }
            let maps: Vec<_> = module.maps.iter().filter(|m| m.executable())
                .map(|m| (m.start,m.end,m.offset)).collect();
            if maps.is_empty() || module.backing.inode == 0 { continue; }
            let key = (module.backing.clone(),maps);
            let main = exe.as_ref().is_some_and(|meta| module.matches(meta));
            let probes = match self.images.remove(&key) {
                Some(p) => p,
                None => inspect_image(root,&module,main,deadline).unwrap_or_default(),
            };
            // If already inside libc we may be past the common prefix.
            let inside=module.executable_at(pc).is_some();
            sites.extend(probes.iter().map(|(&at,&p)| (at,match p {
                Probe::JumpAfter(_) if inside=>Probe::JumpInstruction,
                _=>p,
            })));
            active.insert(key,probes);
        }
        self.images = active;
        if sites.len() > 64 { return Err(error("too many runtime transfer probes")); }
        Ok(sites)
    }
}

fn inspect_image(root: &Path, module: &modules::Module, main: bool, deadline: Instant) -> Result<Sites> {
    let file = ElfFile::from_file(module.open(root,main)?,Default::default())?;
    let obj = file.parse()?;
    let layout = modules::Layout::new(&obj,module)?;
    let mut sites = Sites::new();
    if let Some(notes) = obj.section_by_name(".note.stapsdt")
        && notes.size() <= 1<<20
        && let Some(base) = obj.section_by_name(".stapsdt.base")
    {
        read_notes(notes.data()?,base.address(),&mut sites);
    }
    let path = module.path();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let libc = name.starts_with("libc.so") || name.starts_with("libc-");
    let gcc = name.starts_with("libgcc_s.");
    if main || gcc || libc {
        let mut symbols = BTreeMap::new();
        for (i,sym) in obj.dynamic_symbols().chain(obj.symbols()).enumerate() {
            if i % 512 == 0 && (Instant::now() >= deadline || i > 250_000) { break; }
            if !sym.is_definition() || sym.kind()!=SymbolKind::Text { continue; }
            if let Ok(name) = sym.name() && matches!(name, "_Unwind_DebugHook" |
                "_Unwind_RaiseException" | "_Unwind_Resume" | "_Unwind_ForcedUnwind" |
                "longjmp" | "siglongjmp" | "_longjmp" | "__longjmp" | "__longjmp_chk" | "pthread_exit")
            {
                symbols.insert(name,(sym.address(),sym.size()));
            }
        }
        if let Some(&(at,_))=symbols.get("pthread_exit") {
            sites.insert(at,Probe::ThreadExit);
        }
        if !sites.values().any(|p|matches!(p,Probe::Unwind(_))) {
            let hook = symbols.get("_Unwind_DebugHook").map(|s|s.0)
                .or_else(|| gcc.then(|| stripped_hook(&obj,&symbols)).flatten());
            if let Some(at) = hook {
                #[cfg(target_arch="x86_64")]
                let arg = gimli::X86_64::RSI;
                #[cfg(target_arch="aarch64")]
                let arg = gimli::AArch64::X1;
                sites.insert(at,Probe::Unwind(arg));
            }
        }
        if !sites.values().any(|p|matches!(p,Probe::Longjmp(_))) {
            for (&name,&(at,size)) in &symbols {
                if !name.ends_with("longjmp") && name!="__longjmp_chk" {continue}
                let mut functions = direct_calls(&obj,at,size);
                if name=="__longjmp" {functions.insert(at);}
                for start in functions {
                    if let Some(jump) = jump_instruction(&obj,start) {
                        let probe = if libc && name!="__longjmp" {
                            jump_gate(&obj,at,start,jump).map(Probe::JumpAfter)
                        } else {None};
                        sites.insert(jump,probe.unwrap_or(Probe::JumpInstruction));
                    }
                }
            }
        }
    }
    let mut result = Sites::new();
    for (&at,&probe) in &sites {
        for &instance in &layout.instances {
            if let Some(pc) = layout.runtime(instance,at,module,&[])
                && module.executable_at(pc).is_some() && aligned(pc)
            {
                let relocated=match probe {
                    Probe::JumpAfter(helper)=>layout.runtime(instance,helper,module,&[])
                        .filter(|at|module.executable_at(*at).is_some())
                        .map(Probe::JumpAfter).unwrap_or(Probe::JumpInstruction),
                    _=>probe,
                };
                result.insert(pc,relocated);
            }
        }
    }
    Ok(result)
}

pub(super) fn aligned(pc:u64)->bool {
    !cfg!(target_arch="aarch64") || pc.is_multiple_of(4)
}

fn take<'a>(bytes:&mut &'a [u8],n:usize)->Option<&'a [u8]> {
    let (value,tail)=bytes.split_at_checked(n)?;
    *bytes=tail;
    Some(value)
}

fn read_notes(mut bytes:&[u8],base:u64,sites:&mut Sites) {
    while let Some(h)=take(&mut bytes,12) {
        let len=|n|u32::from_le_bytes(h[n..n+4].try_into().unwrap()) as usize;
        let Some(name)=take(&mut bytes,len(0).next_multiple_of(4)) else {break};
        let Some(desc)=take(&mut bytes,len(4).next_multiple_of(4)) else {break};
        if name!=b"stapsdt\0" || len(0)!=8 || len(8)!=3 || len(4)<24 {continue}
        let word=|n|u64::from_le_bytes(desc[n..n+8].try_into().unwrap());
        if word(16)!=0 {continue} // no semaphore writes
        let Some(at)=word(0).checked_sub(word(8)).and_then(|off|base.checked_add(off))
            .or_else(||base.checked_sub(word(8).checked_sub(word(0))?)) else {continue};
        let mut fields=desc[24..len(4)].split(|&c|c==0);
        let (Some(provider),Some(event),Some(args))=(fields.next(),fields.next(),fields.next()) else {continue};
        let Ok(args)=std::str::from_utf8(args) else {continue};
        let mut args=args.split_ascii_whitespace();
        let probe=match (provider,event) {
            (b"libgcc",b"unwind")=>args.nth(1).and_then(register).map(Probe::Unwind),
            (b"libc",b"longjmp")=>args.nth(2).and_then(register).map(Probe::Longjmp),
            _=>None,
        };
        if let Some(p)=probe {sites.insert(at,p);}
    }
}

fn register(arg:&str)->Option<gimli::Register> {
    let (width,name)=arg.split_once('@')?;
    if !matches!(width,"8"|"-8") {return None}
    #[cfg(target_arch="x86_64")]
    let index=["rax","rdx","rcx","rbx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"]
        .iter().position(|n|*n==name.strip_prefix('%').unwrap_or(name))? as u16;
    #[cfg(target_arch="aarch64")]
    let index=name.strip_prefix('x')?.parse::<u16>().ok().filter(|&n|n<=30)?;
    Some(gimli::Register(index))
}

fn code<'a>(obj:&ElfObject<'a>,at:u64,limit:u64)->Option<&'a [u8]> {
    let s=obj.sections().find(|s|s.kind()==SectionKind::Text && at>=s.address() && at-s.address()<s.size())?;
    let size=limit.min(s.size()-(at-s.address()));
    s.data_range(at,size).ok().flatten()
}

fn direct_calls(obj:&ElfObject<'_>,entry:u64,size:u64)->BTreeSet<u64> {
    let mut calls=BTreeSet::new();
    let Some(bytes)=code(obj,entry,size.min(8192)) else {return calls};
    let Ok((cs,_))=disassembly::decoder(regs::ARCH) else {return calls};
    let Ok(insns)=cs.disasm_all(bytes,entry) else {return calls};
    for op in insns.iter() {
        if disassembly::instruction_flow(regs::ARCH,op.id())!=Flow::Call {continue}
        #[cfg(target_arch="x86_64")]
        if let [0xe8,a,b,c,d]=*op.bytes() {
            calls.insert((op.address()+5).wrapping_add_signed(i32::from_le_bytes([a,b,c,d]) as i64));
        }
        #[cfg(target_arch="aarch64")]
        if let Ok(raw)=op.bytes().try_into().map(i32::from_le_bytes)
            && (raw as u32)>>26==0x25 {
            calls.insert(op.address().wrapping_add_signed(((raw<<6)>>4) as i64));
        }
    }
    calls
}

// A stripped libgcc may keep the out-of-line GCC debug hook but no symbols.
// Accept only a unique shared, empty function called by all three unwinders.
fn stripped_hook(obj:&ElfObject<'_>,symbols:&BTreeMap<&str,(u64,u64)>)->Option<u64> {
    let mut shared: Option<BTreeSet<u64>>=None;
    for name in ["_Unwind_RaiseException","_Unwind_Resume","_Unwind_ForcedUnwind"] {
        let &(at,size)=symbols.get(name)?;
        let calls=direct_calls(obj,at,size);
        if let Some(common)=&mut shared {common.retain(|pc|calls.contains(pc))}
        else {shared=Some(calls)}
    }
    let mut matches=shared?.into_iter().filter(|&pc|{
        let Some(bytes)=code(obj,pc,8) else {return false};
        #[cfg(target_arch="x86_64")]
        return bytes.starts_with(&[0xc3]) || bytes.starts_with(&[0xf3,0x0f,0x1e,0xfa,0xc3]);
        #[cfg(target_arch="aarch64")]
        return bytes.starts_with(&0xd65f03c0u32.to_le_bytes()) || bytes.starts_with(&[0x5f,0x24,0x03,0xd5,0xc0,0x03,0x5f,0xd6]);
    });
    let at=matches.next()?;
    matches.next().is_none().then_some(at)
}

// Only combine sites after verifying both calls. The internal cancellation
// wrapper can follow longjmp in the same image. Its restore sequence is
// adjacent to (but not part of) _longjmp_unwind on some glibc builds.
fn jump_gate(obj:&ElfObject<'_>,entry:u64,start:u64,jump:u64)->Option<u64> {
    let (helper,restore)=jump_calls(obj,entry)?;
    if start==restore {return Some(helper)}
    if start!=helper {return None}
    let (other,private)=jump_calls(obj,entry.checked_add(64)?)?;
    if other!=helper || private!=helper.checked_add(16)? || jump_instruction(obj,private)?!=jump {
        return None
    }
    Some(helper)
}

// Known x86 glibc prologues call _longjmp_unwind unconditionally before
// either restoring registers or restoring the signal mask first.
fn jump_calls(obj:&ElfObject<'_>,entry:u64)->Option<(u64,u64)> {
    if !cfg!(target_arch="x86_64") {return None}
    let bytes=code(obj,entry,64)?;
    let body=bytes.strip_prefix(&[0xf3,0x0f,0x1e,0xfa]).unwrap_or(bytes);
    let entry=entry+(bytes.len()-body.len()) as u64;
    let call=|offset:usize|->Option<u64>{
        if *body.get(offset)?!=0xe8 {return None}
        let rel=i32::from_le_bytes(body.get(offset+1..offset+5)?.try_into().ok()?);
        (entry+offset as u64+5).checked_add_signed(rel as i64)
    };
    if !body.starts_with(&[0x55,0x48,0x89,0xfd,0x53,0x89,0xf3,0x48,0x83,0xec,0x08])
        {return None}
    Some((call(11)?,call(38)?))
}

fn jump_instruction(obj:&ElfObject<'_>,entry:u64)->Option<u64> {
    let bytes=code(obj,entry,512)?;
    // Match the actual restore sequence, then single-step its final branch.
    // Never read or write the encoded return address in jmp_buf.
    #[cfg(target_arch="x86_64")]
    let (load,restore,branch)=(&b"\x48\x8b\x57\x38"[..],&b"\x4c\x89\xc4\x4c\x89\xcd\xff\xe2"[..],2);
    #[cfg(target_arch="aarch64")]
    let (load,restore,branch)=(&b"\x13\x50\x40\xa9"[..],&b"\x3f\x00\x00\xf1\x20\x00\x80\xd2\x20\x10\x80\x9a\xc0\x03\x1f\xd6"[..],4);
    let i=memchr::memmem::find(bytes,restore)?;
    if !memchr::memmem::find(&bytes[..i.min(96)],load).is_some_and(|offset|offset<80) {return None}
    let offset=i+restore.len()-branch;
    let (cs,_)=disassembly::decoder(regs::ARCH).ok()?;
    let ops=cs.disasm_all(bytes,entry).ok()?;
    ops.iter().find(|op|op.address()==entry+offset as u64).map(|op|op.address())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(pc:u64, base:u64, args:&[u8])->Vec<u8> {
        let mut data=Vec::new();
        for v in [8,24+args.len() as u32,3] {data.extend(v.to_le_bytes());}
        data.extend(b"stapsdt\0");
        for v in [pc,base,0] {data.extend(v.to_le_bytes());}
        data.extend(args);
        data.resize(data.len().next_multiple_of(4),0);
        data
    }

    #[test]
    fn reads_only_known_pointer_operands_and_relocates_both_ways() {
        #[cfg(target_arch="x86_64")]
        let (arg,reg)=("%rsi",gimli::X86_64::RSI);
        #[cfg(target_arch="aarch64")]
        let (arg,reg)=("x1",gimli::AArch64::X1);
        let mut bytes=note(0x1000,0x3000,format!("libgcc\0unwind\x008@a 8@{arg}\0").as_bytes());
        bytes.extend(note(0x4020,0x4000,format!("libc\0longjmp\x008@b -4@c -8@{arg}\0").as_bytes()));
        bytes.extend(note(0x4040,0x4000,format!("libc\0longjmp\x008@b -4@c 8@8({arg})\0").as_bytes()));
        bytes.extend(note(0x4100,0x4000,format!("other\0unwind\x008@a 8@{arg}\0").as_bytes()));
        bytes.extend(note(0x4300,0x4000,b"libgcc\0unwind\0bad")[..19].iter());
        let mut sites=Sites::new();
        read_notes(&bytes,0x4000,&mut sites);
        assert_eq!(sites,BTreeMap::from([(0x2000,Probe::Unwind(reg)),(0x4020,Probe::Longjmp(reg))]));
    }
}
