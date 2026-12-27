// Remote array reads and mapped locals have disjoint access paths.
use crate::{Result, bytecode::{Bin, Callee, Op, Program}};
use std::io;

#[derive(Debug,Default,PartialEq,Eq,Clone,Copy)]
pub struct Counts {
    pub logical:usize,
    pub calls:usize,
    pub bytes:usize,
}

pub struct Target {
    pub pid:libc::pid_t,
    pub base:u64,
    pub size:usize,
}

fn fetch(pid:libc::pid_t,addr:u64,out:&mut [u8],counts:&mut Counts) -> io::Result<()> {
    let local=libc::iovec{iov_base:out.as_mut_ptr().cast(),iov_len:out.len()};
    let remote=libc::iovec{iov_base:addr as *mut _,iov_len:out.len()};
    counts.calls+=1;
    // The remote pointer is opaque to this process. The kernel fills only out.
    let n=unsafe{libc::process_vm_readv(pid,&local,1,&remote,1,0)};
    if n<0 {return Err(io::Error::last_os_error());}
    counts.bytes+=n as usize;
    if n as usize!=out.len() {return Err(io::ErrorKind::UnexpectedEof.into());}
    Ok(())
}

fn decode(bytes:&[u8]) -> u64 {
    if bytes.len()==1 {bytes[0] as u64} else {u32::from_le_bytes(bytes.try_into().unwrap()) as u64}
}

pub enum Step {
    Call { callee:Callee, pointer:Option<u64> },
    Done(u64,Counts),
}

// Never construct an exclusive Rust slice over the entire backing. A target
// worker may be using an unrelated slot until the script joins it.
pub trait Shared {
    fn contains(&self,addr:u64)->bool;
    fn load(&self,addr:u64)->Result<u32>;
    fn store(&mut self,addr:u64,value:u32)->Result<()>;
}

// The owner retains the stack frame when execution yields to the debugger.
pub struct Execution {
    regs:[u64;256],
    pc:usize,
    remaining:usize,
    awaiting:Option<u8>,
    bulk:bool,
    cached:bool,
    prefetch:bool,
    counts:Counts,
}

impl Program {
    pub fn start(&self,t:&Target,frame_base:u64,bindings:&[u64],bulk:bool) -> Result<Execution> {
        self.start_with_inputs(t,frame_base,bindings,bulk,&[])
    }

    fn start_with_inputs(&self,t:&Target,frame_base:u64,bindings:&[u64],bulk:bool,inputs:&[u64]) -> Result<Execution> {
        if self.extent>t.size {return Err("invalid array bounds".into());}
        let mut regs=[0;256];
        if self.inputs.len()!=inputs.len() {return Err("missing inputs".into());}
        for ((_,reg),value) in self.inputs.iter().zip(inputs) { regs[*reg as usize]=*value; }
        regs[self.base as usize]=t.base;
        if let Some(r)=self.frame {
            if frame_base==0 || frame_base%4!=0 {return Err("missing shared frame".into());}
            regs[r as usize]=frame_base;
        }
        if self.object_regs.len()!=bindings.len() {return Err("unresolved objects".into());}
        for (&reg,&addr) in self.object_regs.iter().zip(bindings) {
            regs[reg as usize]=addr;
        }
        Ok(Execution{regs,pc:0,remaining:1_000_000,awaiting:None,bulk,
                     cached:false,prefetch:bulk,counts:Counts::default()})
    }

    // The callback test obtains a bounded snapshot through aidbg's own Target::read.
    // Disallow any path that would fetch additional live data or use a target call.
    pub fn sample(&self,base:u64,bytes:&mut [u8],inputs:&[u64]) -> Result<i32> {
        if self.extent!=bytes.len() || self.frame.is_some() || !self.objects.is_empty() {
            return Err("unexpected snapshot layout".into());
        }
        let target=Target{pid:-1,base,size:bytes.len()};
        let mut vm=self.start_with_inputs(&target,0,&[],false,inputs)?;
        vm.cached=true;
        match vm.advance(self,&target,bytes,None,None)? {
            Step::Done(v,_)=>Ok(v as i32),
            Step::Call{..}=>Err("unexpected target call".into()),
        }
    }

    pub fn execute(&self,t:&Target,storage:&mut [u8],bulk:bool) -> Result<(u64,Counts)> {
        let mut vm=self.start(t,0,&[],bulk)?;
        match vm.advance(self,t,storage,None,None)? {
            Step::Done(v,c)=>Ok((v,c)),
            Step::Call{..}=>Err("expected a read-only program".into()),
        }
    }
}

impl Execution {
    pub fn advance(&mut self,program:&Program,t:&Target,storage:&mut [u8],
                   mut shared:Option<&mut dyn Shared>,reply:Option<u32>) -> Result<Step> {
        if storage.len()<program.extent {return Err("invalid VM storage".into());}
        let regs=&mut self.regs;
        match (self.awaiting,reply) {
            (Some(dst),Some(v))=>{
                self.awaiting=None;
                regs[dst as usize]=v as u64;
                self.cached=false;
                self.prefetch=self.bulk;
            }
            (None,None)=>{},
            _=>return Err("missing or unexpected call result".into()),
        }
        while self.remaining!=0 {
            self.remaining-=1;
            let op=program.code[self.pc];
            self.pc+=1;
            match op {
                Op::Imm(d,v)=>regs[d as usize]=v as u64,
                Op::Mov(d,s)=>regs[d as usize]=regs[s as usize],
                Op::Trunc32(d,s)=>regs[d as usize]=regs[s as usize] as u32 as u64,
                Op::Zero(c,to)=>if regs[c as usize]==0 {self.pc=to as usize},
                Op::Jump(to)=>self.pc=to as usize,
                Op::Ret(r)=>return Ok(Step::Done(regs[r as usize],self.counts)),
                Op::Store{ptr,src,offset}=>{
                    let addr=regs[ptr as usize].checked_add_signed(offset as i64).ok_or("address overflow")?;
                    shared.as_mut().ok_or("missing mapping")?.store(addr,regs[src as usize] as u32)?;
                }
                Op::Call{callee,ptr,dst}=>{
                    let pointer=ptr.map(|r|regs[r as usize]);
                    if let Some(addr)=pointer && !shared.as_ref().is_some_and(|s|s.contains(addr)) {
                        return Err("call argument outside shared storage".into());
                    }
                    self.awaiting=Some(dst);
                    return Ok(Step::Call{callee,pointer});
                }
                Op::Binary(op,d,a,b)=>{
                    let x=regs[a as usize];
                    let y=regs[b as usize];
                    regs[d as usize]=match op {
                        Bin::Add32=>(x as u32).wrapping_add(y as u32) as u64,
                        Bin::Add64=>x.wrapping_add(y),
                        Bin::Mul64=>x.wrapping_mul(y),
                        Bin::Shl64=>x.wrapping_shl(y as u32),
                        Bin::Shr32=>(x as u32).wrapping_shr(y as u32) as u64,
                        Bin::And32=>x&y,
                        Bin::Ult=>(x<y) as u64,
                        Bin::Ne=>(x!=y) as u64,
                    }
                }
                Op::Load{dst,ptr,bytes,volatile,offset}=>{
                    let addr=regs[ptr as usize].checked_add_signed(offset as i64).ok_or("address overflow")?;
                    if bytes==4 && let Some(memory)=shared.as_ref() && memory.contains(addr) {
                        regs[dst as usize]=memory.load(addr)? as u64;
                        continue;
                    }
                    self.counts.logical+=1;
                    if t.pid<0 && (volatile || !self.cached) {return Err("expected snapshot load".into());}
                    if bytes==4 && program.object_regs.iter().any(|&r|regs[r as usize]==addr) {
                        let mut word=[0u8;4];
                        fetch(t.pid,addr,&mut word,&mut self.counts)?;
                        regs[dst as usize]=decode(&word);
                        continue;
                    }
                    let idx=addr.checked_sub(t.base).ok_or("before array")? as usize;
                    let end=idx.checked_add(bytes as usize).filter(|&n| n<=program.extent).ok_or("past array")?;
                    if !volatile && self.prefetch && !self.cached {
                        self.prefetch=false;
                        // Unreadable speculative bytes must not prevent a valid field read.
                        match fetch(t.pid,t.base,&mut storage[..program.extent],&mut self.counts) {
                            Ok(())=>self.cached=true,
                            Err(e) if e.raw_os_error()==Some(libc::EFAULT) || e.kind()==io::ErrorKind::UnexpectedEof=>{},
                            Err(e)=>return Err(e.into()),
                        }
                    }
                    regs[dst as usize]=if self.cached && !volatile {
                        decode(&storage[idx..end])
                    } else {
                        let mut buf=[0;4];
                        let field=&mut buf[..bytes as usize];
                        fetch(t.pid,addr,field,&mut self.counts)?;
                        decode(field)
                    };
                }
            }
        }
        Err("loop limit exceeded".into())
    }
}
