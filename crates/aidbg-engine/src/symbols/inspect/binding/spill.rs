//! Private functions may use an internal calling convention. For a parameter
//! whose DWARF describes a *future* stack slot, require a straight-line copy
//! from the proposed incoming register into exactly that slot. The selected
//! prefix is checked again against the stopped thread before using the value.
use capstone::{Capstone,arch::DetailsArchInsn};
use gimli::{Register,X86_64 as X};

const PREFIX:usize=64;

pub(super) fn evidence(pid:i32,pc:u64,len:u64,offset:i64,width:usize,reg:Register)->Option<Vec<u8>> {
    let mut buf=[0;PREFIX];
    let limit=len.min(PREFIX as u64) as usize;
    let count=crate::trace::read_process_memory(pid,pc,&mut buf[..limit]).ok()?;
    let code=&buf[..count];
    let n=verify(crate::regs::ARCH,code,offset,width,reg)?;
    Some(code[..n].to_vec())
}

fn verify(arch:&str,code:&[u8],offset:i64,width:usize,reg:Register)->Option<usize>{
    let (mut decoder,_)=crate::disassembly::decoder(arch).ok()?;
    decoder.set_detail(true).ok()?;
    let insns=decoder.disasm_count(code,0,16).ok()?;
    match arch {
        "x86_64"=>x86(&decoder,&insns,offset,width,reg),
        "aarch64"=>arm(&decoder,&insns,offset,width,reg),
        _=>None,
    }
}

fn x86(decoder:&Capstone,insns:&capstone::Instructions<'_>,offset:i64,width:usize,reg:Register)->Option<usize>{
    use capstone::arch::x86::X86OperandType::*;
    fn source(name:&str)->Option<Register>{
        Some(match name {
            "rdi"|"edi"|"di"|"dil"=>X::RDI, "rsi"|"esi"|"si"|"sil"=>X::RSI,
            "rdx"|"edx"|"dx"|"dl"=>X::RDX, "rcx"|"ecx"|"cx"|"cl"=>X::RCX,
            "r8"|"r8d"|"r8w"|"r8b"=>X::R8, "r9"|"r9d"|"r9w"|"r9b"=>X::R9,
            _=>return None,
        })
    }
    let mut ops=insns.iter().peekable();
    if ops.peek()?.mnemonic()==Some("endbr64"){ops.next();}
    let push=ops.next()?;
    let mov=ops.next()?;
    if (push.mnemonic()?,push.op_str()?)!=("push","rbp") ||
        (mov.mnemonic()?,mov.op_str()?)!=("mov","rbp, rsp") {return None}
    // At this point the entry CFA is rbp + saved RBP + return address.
    let disp=offset.checked_add(16)?;
    let mut accumulator=None;
    for op in ops {
        if op.mnemonic()? != "mov" {return None}
        let detail=decoder.insn_detail(op).ok()?;
        let arch=detail.arch_detail();
        let mut args=arch.x86()?.operands();
        let to=args.next()?;
        let from=args.next()?;
        let Reg(src)=from.op_type else{return None};
        let name=decoder.reg_name(src)?;
        match to.op_type {
            // GCC sometimes moves the incoming argument to EAX before
            // storing just its low byte or word.
            Reg(dst) if decoder.reg_name(dst)?=="eax" && from.size==4=>{
                accumulator=source(&name);
            }
            Mem(addr) if decoder.reg_name(addr.base())?=="rbp" &&
                addr.index().0==0 && addr.segment().0==0=>{
                if addr.disp()!=disp{continue}
                let actual=match name.as_str() {"al"|"ax"|"eax"=>accumulator, _=>source(&name)};
                return (actual==Some(reg) && to.size as usize==width)
                    .then_some(op.address() as usize+op.bytes().len())
            }
            _=>return None,
        }
    }
    None
}

fn arm(decoder:&Capstone,insns:&capstone::Instructions<'_>,offset:i64,width:usize,reg:Register)->Option<usize>{
    use capstone::arch::arm64::{Arm64OperandType::*,Arm64Shift};
    if reg.0>=8{return None}
    let mut sp=0i64;
    let mut fp=None;
    for op in insns.iter(){
        let name=op.mnemonic()?;
        let detail=decoder.insn_detail(op).ok()?;
        let arch=detail.arch_detail();
        let a=arch.arm64()?;
        let args=a.operands().collect::<Vec<_>>();
        match name {
            "bti"|"paciasp"|"pacibsp"=>continue,
            "sub" if sp==0 && op.op_str()?.starts_with("sp, sp, ")=>{
                let imm=args.get(2)?;
                if !matches!(imm.shift,Arm64Shift::Invalid){return None}
                let Imm(n)=imm.op_type else{return None};
                sp=n.checked_neg()?;
            }
            "stp" if sp==0 && a.writeback() && args.len()==3=>{
                let (Reg(r1),Reg(r2),Mem(addr))=(args[0].op_type.clone(),args[1].op_type.clone(),args[2].op_type.clone()) else{return None};
                if !matches!(decoder.reg_name(r1)?.as_str(),"fp"|"x29") ||
                    !matches!(decoder.reg_name(r2)?.as_str(),"lr"|"x30") ||
                    decoder.reg_name(addr.base())?!="sp" || addr.index().0!=0 || addr.disp()>=0{return None}
                sp=addr.disp().into();
            }
            "mov" if matches!(op.op_str()?,"x29, sp"|"fp, sp")=>fp=Some(sp),
            "str"|"strh"|"strb" if !a.writeback() && args.len()==2=>{
                let Reg(src)=args[0].op_type else{return None};
                let Mem(addr)=args[1].op_type else{return None};
                if addr.index().0!=0{return None}
                let base=match decoder.reg_name(addr.base())?.as_str(){
                    "sp"=>sp,"fp"|"x29"=>fp?,_=>return None,
                };
                if base.checked_add(i64::from(addr.disp()))?!=offset{continue}
                let expected=match (name,width) {
                    ("str",8)=>format!("x{}",reg.0),
                    ("str",4)|("strh",2)|("strb",1)=>format!("w{}",reg.0),
                    _=>return None,
                };
                return (decoder.reg_name(src)?==expected).then_some(op.address() as usize+op.bytes().len());
            }
            _=>return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_x86_arguments_need_a_proven_copy(){
        let bytes=[0x55,0x48,0x89,0xe5,0x48,0x89,0x7d,0xe8,0x89,0x75,0xe4];
        assert_eq!(verify("x86_64",&bytes,-40,8,X::RDI),Some(8));
        assert_eq!(verify("x86_64",&bytes,-44,4,X::RSI),Some(11));
        assert_eq!(verify("x86_64",&bytes,-44,4,X::RDI),None);
        assert_eq!(verify("x86_64",&bytes,-40,4,X::RDI),None);
        let bytes=[0x55,0x48,0x89,0xe5,0x89,0xf8,0x66,0x89,0x45,0xfc];
        assert_eq!(verify("x86_64",&bytes,-20,2,X::RDI),Some(10));
        assert_eq!(verify("x86_64",&bytes[..9],-20,2,X::RDI),None);
    }
    #[test]
    fn private_arm_arguments_need_a_proven_copy(){
        // sub sp,sp,#16 / str w0,[sp,#12]
        let bytes=[0xff,0x43,0x00,0xd1,0xe0,0x0f,0x00,0xb9];
        assert_eq!(verify("aarch64",&bytes,-4,4,Register(0)),Some(8));
        assert_eq!(verify("aarch64",&bytes,-4,4,Register(1)),None);
        assert_eq!(verify("aarch64",&bytes,-8,4,Register(0)),None);
        assert_eq!(verify("aarch64",&bytes,-4,2,Register(0)),None);
    }
}
