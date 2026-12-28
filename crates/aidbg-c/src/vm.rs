//! Resumable, single-owner interpreter. Remote addresses are always numbers.
//! Only the embedding session may touch mappings or dispatch a native function.
use crate::{Abi,Definitions,Error,Program,Result,Stream,
    bytecode::{Access,Action,Bulk,Instruction},module::Key,numeric};
use std::{collections::BTreeSet,sync::Arc,time::{Duration,Instant}};

const WINDOW:usize=65536;
const MAX_INSTRUCTIONS:u64=8_000_000;
const MAX_TRANSFER:u64=64*1024*1024;
const MAX_OUTPUT:u64=1024*1024;

pub trait Memory {
    /// Changes when the debugger writes memory or resumes a thread during
    /// a scheduling yield. Concurrent application stores obey C semantics.
    fn epoch(&self)->u64 {0}
    fn read(&mut self,address:u64,length:usize)->Result<Vec<u8>>;
    /// Return None only for a recoverable speculative short read.
    fn window(&mut self,address:u64,length:usize)->Result<Option<Vec<u8>>> {
        self.read(address,length).map(Some)
    }
    /// Packed fields at address + i*stride, all inside one plain array.
    fn gather(&mut self,_address:u64,_stride:usize,_width:usize,_count:usize)->Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn read_shared(&mut self,address:u64,bytes:&mut [u8])->Result<()>;
    fn write_shared(&mut self,address:u64,bytes:&[u8])->Result<()>;
    fn output(&mut self,stream:Stream,bytes:&[u8])->Result<()>;
    /// None flushes all debugger streams. Immediate sinks have no backlog.
    fn flush_output(&mut self,_stream:Option<Stream>)->Result<()> {Ok(())}
}

#[derive(Debug,Clone,Copy)]
pub struct Shared {
    pub stack:u64,
    pub statics:u64,
    pub capacity:usize,
    /// Entire reservation including guard pages.
    pub start:u64,
    pub end:u64,
}
#[derive(Clone,Copy,Debug)]
pub struct External {
    pub address:u64,
    pub batch:bool,
    pub volatile:bool,
}
#[derive(Default,Debug)]
pub struct Bindings {
    pub shared:Option<Shared>,
    pub imports:Vec<Option<External>>,
}
#[derive(Debug,Clone,Copy,Default)]
pub struct Statistics {
    pub instructions:u64,
    pub native_calls:u32,
    pub logical_reads:u64,
    pub remote_reads:u64,
    pub remote_bytes:u64,
    pub shared_read:u64,
    pub shared_written:u64,
    pub output_bytes:u64,
    pub output_time:Duration,
    pub elapsed:Duration,
    pub yields:u32,
    pub fallback_reads:u64,
}

#[derive(Debug)]
pub enum Step {
    Control { op:crate::Control, args:Vec<u64>, position:u32 },
    /// The host now owns the return value. Close any outstanding scopes
    /// before publishing it, including when main returned inside a stop.
    Done(i32),
    Call { index:usize, values:Vec<u64> },
    Yield,
}

#[derive(Default,Debug,Clone,Copy)]
struct Register {
    word:u64,
    // An integer-to-pointer conversion may lack provenance. A pointer derived
    // from an array or a local retains the object through SSA copies and phi.
    object:Option<u32>,
    capture:Option<u16>,
    generation:u32,
}
impl Register {
    fn raw(word:u64)->Self {Self{word,..Default::default()}}
}
#[derive(Debug,Clone,Copy)]
pub(crate) struct Bound {
    base:u64,
    size:usize,
    constant:bool,
    local:bool,
    active:bool,
    generation:u32,
    stride:usize,
    batch:bool,
    volatile:bool,
}

impl Bound {
    pub fn remote(base:u64,size:usize,stride:usize,batch:bool,volatile:bool)->Self {
        Self{base,size,constant:true,local:false,active:true,generation:0,stride,batch,volatile}
    }
    pub fn local(base:u64,size:usize,active:bool,constant:bool)->Self {
        Self{base,size,constant,local:true,active,generation:0,stride:0,batch:false,volatile:false}
    }
}

pub(crate) struct Layout {
    pub objects:Vec<Bound>,
    pub initialize:BTreeSet<Key>,
    pub private:Vec<u8>,
}

struct Cache { start:u64, bytes:Vec<u8>, epoch:u64, stride:usize, width:usize }
impl Cache {
    fn read(&self,address:u64,n:usize)->Option<&[u8]> {
        let mut start=usize::try_from(address.checked_sub(self.start)?).ok()?;
        if self.stride>0 {
            let within=start%self.stride;
            if within+n>self.width {return None}
            start=start/self.stride*self.width+within;
        }
        self.bytes.get(start..start.checked_add(n)?)
    }
}

// Non-canonical on x86-64, outside Linux user memory on AArch64. A
// synthetic address never exposes a host pointer. Private C storage and
// read-only frame captures use separate ranges and lifetime checks.
pub(crate) const PRIVATE_BASE:u64 = 0xfffd_0000_0000_0000;
const SNAPSHOT_BASE:u64 = 0xfffe_0000_0000_0000;
struct Capture { generation:u32, bytes:Vec<u8> }
fn snapshot_base(generation:u32)->u64 {SNAPSHOT_BASE+(u64::from(generation)<<17)}
pub struct Execution {
    pub program:Arc<Program>,
    pub stats:Statistics,
    regs:Vec<Register>,
    pc:usize,
    pending:Option<(u16,Abi)>,
    expected_capture:Option<u32>,
    captures:Vec<Capture>,
    generation:u32,
    objects:Vec<Bound>,
    shared:Option<Shared>,
    private:Vec<u8>,
    private_transfer:u64,
    cache:Option<Cache>,
    done:bool,
}

fn bounds(name:&str)->Error {Error::new("C_BOUNDS",0,format!("access outside the live object {name}"))}
fn address_error()->Error {Error::new("C_BOUNDS",0,"pointer arithmetic overflow")}
fn range(addr:u64,len:usize)->Result<u64> {addr.checked_add(len as u64).ok_or_else(address_error)}

impl Execution {
    /// The caller publishes `next` only after all bindings have been checked.
    pub fn start(program:Arc<Program>,next:&mut Definitions,bindings:&Bindings,mem:&mut impl Memory)->Result<Self> {
        if !program.has_main() {return Err(Error::internal("no C entry"));}
        let layout=next.addresses(&program,bindings)?;
        let regs=vec![Register::default();program.code.registers];
        if let Some(s)=bindings.shared {next.initialize(&layout,s.statics,mem)?;}
        Ok(Self{program,regs,pc:0,pending:None,objects:layout.objects,shared:bindings.shared,
            private:layout.private,private_transfer:0,
            cache:None,expected_capture:None,captures:vec![],generation:0,done:false,stats:Statistics::default()})
    }
    pub fn resume_capture(&mut self,bytes:Vec<u8>)->Result<()> {
        if self.expected_capture.map(|n|n as usize)!=Some(bytes.len()) {
            return Err(Error::new("C_LOCAL_TYPE",0,"Frame layout or capture length changed."));
        }
        if self.captures.len()>=256 || bytes.len()+self.captures.iter().map(|c|c.bytes.len()).sum::<usize>()>256*1024 {
            return Err(Error::limit("frame snapshots exceed 256 objects or 256 KiB"));
        }
        let (dst,_)=self.pending.take().ok_or_else(||Error::internal("missing frame query"))?;
        self.expected_capture=None;
        self.cache=None;
        self.generation=self.generation.checked_add(1).ok_or_else(||bounds("frame generation"))?;
        self.regs[dst as usize]=Register{word:snapshot_base(self.generation),capture:Some(self.captures.len() as u16),generation:self.generation,object:None};
        self.captures.push(Capture{generation:self.generation,bytes});
        Ok(())
    }
    fn snapshot(&self,ptr:Register,addr:u64,n:usize)->Result<&[u8]> {
        let invalid=||bounds("target_local (expired or out of bounds)");
        let item=self.captures.get(ptr.capture.ok_or_else(invalid)? as usize)
            .filter(|c|c.generation==ptr.generation).ok_or_else(invalid)?;
        let off=addr.checked_sub(snapshot_base(ptr.generation)).ok_or_else(invalid)? as usize;
        let rest=item.bytes.get(off..).ok_or_else(invalid)?;
        if rest.len()<n {return Err(invalid())}
        Ok(rest)
    }
    pub fn resume(&mut self,word:u64)->Result<()> {
        if self.expected_capture.is_some() {return Err(Error::internal("expected a typed frame result"))}
        let (dst,abi)=self.pending.take().ok_or_else(||Error::internal("unexpected target return"))?;
        self.cache=None;
        self.regs[dst as usize]=Register::raw(match abi {
            Abi::Int(n)=>numeric::extend(word,8*n as u32,true),
            Abi::UInt(n)=>numeric::extend(word,8*n as u32,false),
            Abi::Void=>0,
            Abi::Pointer(_)|Abi::Float(_)=>word,
        });
        Ok(())
    }
    fn check(&self,ptr:Register,addr:u64,n:usize)->Result<Option<usize>> {
        let end=range(addr,n)?;
        if ptr.capture.is_some() || addr>=SNAPSHOT_BASE || end>SNAPSHOT_BASE {return Err(bounds("private target_local snapshot"));}
        if let Some(id)=ptr.object {
            let i=id as usize;
            let o=&self.program.objects[i];
            let b=self.objects[i];
            if !b.active || b.generation!=ptr.generation || addr<b.base || o.size!=0 && end>range(b.base,o.size)? {
                return Err(bounds(&o.name));
            }
            if b.local {return Ok(Some(i));}
        }
        // Integer round trips and pointer fields loaded from C objects can
        // lose provenance. Never let either reserved range fall through to
        // target reads, even in a reader with no shared-memory grant.
        let private=addr>=PRIVATE_BASE || end>PRIVATE_BASE;
        if private || self.shared.is_some_and(|s|addr<s.end && end>s.start) {
            if ptr.object.is_none() {
                for (i,b) in self.objects.iter().enumerate() {
                    if b.local && b.active && addr>=b.base && end<=range(b.base,b.size)? {
                        return Ok(Some(i));
                    }
                }
            }
            return Err(bounds(if private {"private C storage"} else {"shared C storage"}));
        }
        if addr==0 && n>0 {return Err(Error::new("C_READ",0,"null pointer"));}
        Ok(None)
    }
    fn offset(&self,base:Register,offset:u64,stride:u32,neg:bool,signed:bool)->Result<Register> {
        let count=if signed {offset as i64 as i128}else{offset as i128};
        let delta=count*stride as i128;
        let word=u64::try_from(base.word as i128+if neg {-delta}else{delta}).map_err(|_|address_error())?;
        if base.capture.is_some() {self.snapshot(base,word,0)?;}
        else if base.object.is_some() {self.check(base,word,0)?;}
        Ok(Register{word,..base})
    }
    fn remote(&mut self,address:u64,size:usize,mem:&mut impl Memory)->Result<Vec<u8>> {
        self.stats.remote_reads+=1;
        let bytes=mem.read(address,size)?;
        self.stats.remote_bytes+=bytes.len() as u64;
        if bytes.len()!=size {return Err(Error::new("C_READ",0,"short target read"));}
        Ok(bytes)
    }

    fn prefetch(&mut self,i:usize,addr:u64,n:usize,mem:&mut impl Memory)->Result<()> {
        let object=self.objects[i];
        let size=self.program.objects[i].size;
        let offset=(addr-object.base) as usize;
        let epoch=mem.epoch();
        let step=object.stride;
        self.stats.remote_reads+=1;
        // Wide rows waste most of a dense window. Gather only this field
        // from a group of at most 256 rows. Align groups by array index so
        // descending loops get the same reuse as ascending loops.
        let (start,stride,count,bytes)=if step>=128 && offset%step+n<=step && size.is_multiple_of(step) {
            let first=offset/step/256*256;
            let count=(size/step-first).min(256);
            let start=object.base+(first*step+offset%step) as u64;
            (start,step,count*n,mem.gather(start,step,n,count)?)
        }else{
            let mut start=addr-(offset%WINDOW) as u64;
            if addr-start+n as u64>WINDOW as u64 {start=addr;}
            let remaining=range(object.base,size)?-start;
            let count=WINDOW.min(remaining as usize);
            (start,0,count,mem.window(start,count)?)
        };
        self.stats.remote_bytes+=bytes.as_ref().map_or(0, |b|b.len() as u64);
        if let Some(bytes)=bytes && bytes.len()==count {
            self.cache=(epoch==mem.epoch()).then_some(Cache{start,bytes,epoch,stride,width:n});
        } else {
            self.objects[i].batch=false;
            self.stats.fallback_reads+=1;
            self.cache=None;
        }
        Ok(())
    }

    fn private_slice(&mut self,addr:u64,n:usize)->Result<&mut [u8]> {
        let off=addr.checked_sub(PRIVATE_BASE).ok_or_else(address_error)? as usize;
        self.private_transfer+=n as u64;
        self.private.get_mut(off..off.checked_add(n).ok_or_else(address_error)?)
            .ok_or_else(||bounds("private C storage"))
    }
    fn read_local(&mut self,addr:u64,out:&mut [u8],mem:&mut impl Memory)->Result<()> {
        if addr>=PRIVATE_BASE {
            out.copy_from_slice(self.private_slice(addr,out.len())?);
        } else {
            mem.read_shared(addr,out)?;
            self.stats.shared_read+=out.len() as u64;
        }
        Ok(())
    }
    fn write_local(&mut self,addr:u64,data:&[u8],mem:&mut impl Memory)->Result<()> {
        if addr>=PRIVATE_BASE {
            self.private_slice(addr,data.len())?.copy_from_slice(data);
        } else {
            mem.write_shared(addr,data)?;
            self.stats.shared_written+=data.len() as u64;
            self.cache=None;
        }
        Ok(())
    }
    fn read(&mut self,ptr:Register,addr:u64,a:Access,mem:&mut impl Memory)->Result<u64> {
        let n=a.bytes as usize;
        let mut value=[0u8;8];
        self.stats.logical_reads+=1;
        if ptr.capture.is_some() {
            value[..n].copy_from_slice(&self.snapshot(ptr,addr,n)?[..n]);
        } else if self.check(ptr,addr,n)?.is_some() {
            self.read_local(addr,&mut value[..n],mem)?;
        } else if !a.volatile && let Some(id)=ptr.object
            && self.objects[id as usize].batch {
            let i=id as usize;
            // A concurrent stop can occur between loads in a single slice.
            if self.cache.as_ref().is_some_and(|c|c.epoch!=mem.epoch()) {self.cache=None}
            if (a.repeated || self.objects[i].stride==0)
                && self.cache.as_ref().and_then(|c|c.read(addr,n)).is_none() {
                self.prefetch(i,addr,n,mem)?;
            }
            if let Some(bytes)=self.cache.as_ref().and_then(|c|c.read(addr,n)) {value[..n].copy_from_slice(bytes);}
            else {value[..n].copy_from_slice(&self.remote(addr,n,mem)?);}
        } else {
            value[..n].copy_from_slice(&self.remote(addr,n,mem)?);
        }
        Ok(u64::from_le_bytes(value))
    }

    fn store(&mut self,ptr:Register,a:Access,word:u64,mem:&mut impl Memory)->Result<()> {
        let addr=range(ptr.word,a.offset as usize)?;
        let n=a.bytes as usize;
        let Some(i)=self.check(ptr,addr,n)? else {
            return Err(Error::new("C_WRITE_DENIED",0,"direct writes to target objects are not supported"));
        };
        if self.objects[i].constant {
            return Err(Error::new("C_WRITE_DENIED",0,"constant C object"));
        }
        let mut data=word.to_le_bytes();
        if a.shift!=0 || a.bits!=8*a.bytes {
            self.read_local(addr,&mut data[..n],mem)?;
            crate::module::set_bits(&mut data[..n],a.shift as usize,a.bits as usize,word)
                .ok_or_else(||bounds("bit field"))?;
        }
        self.write_local(addr,&data[..n],mem)
    }

    fn string(&mut self,ptr:Register,precision:Option<usize>,mem:&mut impl Memory)->Result<Vec<u8>> {
        let limit=precision.unwrap_or(4096);
        let mut bytes=Vec::new();
        while bytes.len()<limit {
            let addr=range(ptr.word,bytes.len())?;
            if ptr.capture.is_some() {
                let byte=self.snapshot(ptr,addr,1)?[0];
                if byte==0{return Ok(bytes)}
                bytes.push(byte);
                continue
            }
            let local=self.check(ptr,addr,1)?;
            let mut n=(limit-bytes.len()).min(64).min(4096-(addr as usize % 4096));
            if let Some(i)=local.or_else(||ptr.object.map(|x|x as usize)) {
                let object=self.objects[i];
                let length=object.size;
                if length!=0 {n=n.min((range(object.base,length)?-addr) as usize);}
                if object.volatile {n=1;}
            }
            let chunk=if local.is_some() {
                let mut tmp=vec![0;n];
                self.read_local(addr,&mut tmp,mem)?;
                tmp
            } else {
                self.remote(addr,n,mem)?
            };
            if let Some(end)=chunk.iter().position(|v|*v==0) {
                bytes.extend_from_slice(&chunk[..end]);
                return Ok(bytes);
            }
            bytes.extend_from_slice(&chunk);
        }
        if precision.is_none() {return Err(Error::new("C_STRING",0,"missing string terminator within 4096 bytes, use a bounded %.Ns conversion"));}
        Ok(bytes)
    }

    fn block_read(&mut self,ptr:Register,n:usize,literal:Option<&[u8]>,mem:&mut impl Memory)->Result<Vec<u8>> {
        if let Some(bytes)=literal {
            return bytes.get(..n).map(<[u8]>::to_vec).ok_or_else(||bounds("string literal"));
        }
        if ptr.capture.is_some() {return Ok(self.snapshot(ptr,ptr.word,n)?[..n].to_vec());}
        if self.check(ptr,ptr.word,n)?.is_some() {
            let mut bytes=vec![0;n];
            self.read_local(ptr.word,&mut bytes,mem)?;
            return Ok(bytes);
        }
        self.remote(ptr.word,n,mem)
    }

    fn bulk(&mut self,op:&Bulk,lit:&[Option<Arc<[u8]>>;2],args:[Register;3],mem:&mut impl Memory)->Result<Register> {
        let [dst,src,len]=args;
        let n=usize::try_from(len.word).map_err(|_|bounds("memory operation"))?;
        if n>WINDOW {return Err(Error::limit("memory operation exceeds 64 KiB"));}
        if !op.writes() {
            if n==0 {return Ok(Register::raw(0));}
            let a=self.block_read(dst,n,lit[0].as_deref(),mem)?;
            let b=self.block_read(src,n,lit[1].as_deref(),mem)?;
            return Ok(Register::raw(a.cmp(&b) as i32 as u64));
        }
        if n==0 {return Ok(dst);}
        let Some(i)=self.check(dst,dst.word,n)? else {
            return Err(Error::new("C_WRITE_DENIED",0,"memory operations can only write script-owned objects"));
        };
        if self.objects[i].constant {
            return Err(Error::new("C_WRITE_DENIED",0,"constant C object"));
        }
        let bytes=if matches!(op,Bulk::Fill) {vec![src.word as u8;n]}else{
            if matches!(op,Bulk::Copy) && lit[1].is_none() && dst.word.abs_diff(src.word)<n as u64 {
                return Err(Error::new("C_BOUNDS",0,"overlapping memcpy ranges. Use memmove."));
            }
            self.block_read(src,n,lit[1].as_deref(),mem)?
        };
        self.write_local(dst.word,&bytes,mem)?;
        Ok(dst)
    }

    fn effect(&mut self,action:&Action,args:&[u16],mem:&mut impl Memory)->Result<Register> {
        let arg=|i:usize|self.regs[args[i] as usize];
        let result=match action {
            Action::Object(i)=>{
                let b=self.objects[*i];
                if !b.active {return Err(bounds(&self.program.objects[*i].name));}
                return Ok(Register{word:b.base,object:Some(*i as u32),capture:None,generation:b.generation});
            }
            Action::Enter(i)=>{
                let b=&mut self.objects[*i];
                if b.active {return Err(Error::internal("C object already active"));}
                b.generation=b.generation.checked_add(1).ok_or_else(||Error::limit("frame generations"))?;
                b.active=true;
                let size=self.program.objects[*i].size;
                // Never expose bytes from a previous activation through a local.
                let base=b.base;
                if base>=PRIVATE_BASE {self.private_slice(base,size)?.fill(0);}
                else {self.write_local(base,&vec![0;size],mem)?;}
                0
            }
            Action::DropCapture=>{
                self.captures.pop().ok_or_else(||Error::internal("unbalanced frame release"))?;
                0
            }
            Action::Leave(i)=>{self.objects[*i].active=false;0}
            Action::Initialize(i,data)=>{
                let object=&self.objects[*i];
                if !object.local || !object.active || data.len()!=self.program.objects[*i].size {
                    return Err(bounds(&self.program.objects[*i].name));
                }
                self.write_local(object.base,data,mem)?;
                0
            }
            Action::Offset{stride,negative,signed}=>return self.offset(arg(0),arg(1).word,*stride,*negative,*signed),
            Action::Load(a)=>{
                let ptr=arg(0);
                let addr=range(ptr.word,a.offset as usize)?;
                let raw=self.read(ptr,addr,*a,mem)?;
                numeric::extend(raw>>a.shift,a.bits as u32,a.signed)
            }
            Action::Store(a)=>{
                if arg(1).capture.is_some() {return Err(bounds("cannot store a frame reference in target memory"))}
                self.store(arg(0),*a,arg(1).word,mem)?;0
            }
            Action::Bulk(op,lit)=>return self.bulk(op,lit,[arg(0),arg(1),arg(2)],mem),
            Action::Cast(from,to)=>numeric::cast(arg(0).word,*from,*to)?,
            Action::Float(op,ty)=>op.float(arg(0).word,arg(1).word,*ty)?,
            Action::Native(_)|Action::Control(_)=>return Err(Error::internal("suspension outside dispatch")),
            Action::Flush(stream)=>{
                let start=Instant::now();
                mem.flush_output(*stream)?;
                self.stats.output_time+=start.elapsed();
                0
            }
            Action::Print(plan)=>{
                let start=Instant::now();
                let inputs:Vec<_>=args.iter().map(|r|self.regs[*r as usize]).collect();
                let words:Vec<_>=inputs.iter().map(|r|r.word).collect();
                let (bytes,ret)=plan.render(&words,|i,limit|self.string(inputs[i],limit,mem))?;
                self.stats.output_bytes+=bytes.len() as u64;
                if self.stats.output_bytes>MAX_OUTPUT {return Err(Error::limit("C output exceeds 1 MiB"));}
                mem.output(plan.stream,&bytes)?;
                self.stats.output_time+=start.elapsed();
                ret
            }
        };
        Ok(Register::raw(result))
    }
    pub fn advance(&mut self,mem:&mut impl Memory,budget:Duration)->Result<Step> {
        if self.done || self.pending.is_some() {return Err(Error::internal("C frame is not runnable"));}
        if self.cache.as_ref().is_some_and(|c|c.epoch!=mem.epoch()) { self.cache=None; }
        let start=Instant::now();
        let result=self.run(mem,start,budget);
        self.stats.elapsed+=start.elapsed();
        if !matches!(result,Ok(Step::Yield)) { self.cache=None; }
        match &result {
            Ok(Step::Yield)=>self.stats.yields+=1,
            Ok(Step::Call{..})=>self.stats.native_calls+=1,
            Ok(Step::Control{..})=>(),
            _=>self.done=true,
        }
        result
    }
    fn run(&mut self,mem:&mut impl Memory,start:Instant,budget:Duration)->Result<Step> {
        use Instruction::*;
        let p=self.program.clone();
        let code=&p.code;
        let slice_end=(self.stats.instructions+32768).min(MAX_INSTRUCTIONS);
        loop {
            if self.stats.instructions.is_multiple_of(128) {
                let elapsed=start.elapsed();
                if self.stats.instructions>=MAX_INSTRUCTIONS || self.stats.elapsed+elapsed>=Duration::from_secs(2)
                    || self.stats.remote_bytes+self.stats.shared_read+self.stats.shared_written+self.private_transfer>MAX_TRANSFER {
                    return Err(Error::limit("C execution budget exhausted"));
                }
                if self.stats.instructions>=slice_end || elapsed>=budget {return Ok(Step::Yield);}
            }
            let op=*code.instructions.get(self.pc).ok_or_else(||Error::internal("C program counter"))?;
            self.pc+=1;
            self.stats.instructions+=1;
            let regs=&mut self.regs;
            let (dst,val)=match op {
                Imm(dst,value)=>(dst,Register::raw(value)),
                Move(dst,src)=>(dst,regs[src as usize]),
                Narrow(dst,src,bits,signed)=>(dst,Register::raw(numeric::extend(regs[src as usize].word,bits as u32,signed))),
                Neg(dst,src)=>(dst,Register::raw(regs[src as usize].word.wrapping_neg())),
                Not(dst,src)=>(dst,Register::raw(!regs[src as usize].word)),
                Select(dst,c,a,b)=>(dst,regs[if regs[c as usize].word!=0 {a}else{b} as usize]),
                Op(bin,dst,a,b)=>(dst,Register::raw(bin.eval(regs[a as usize].word,regs[b as usize].word)?)),
                Jump(pc)=>{self.pc=pc as usize;continue;}
                Zero(reg,pc)=>{if regs[reg as usize].word==0 {self.pc=pc as usize;}continue;}
                Return(reg)=>return Ok(Step::Done(regs[reg as usize].word as i32)),
                Effect{dst,index,args}=>{
                    let effect=&p.effects[index as usize];
                    let args=&code.args[args as usize..args as usize+effect.arity];
                    if let Action::Control(op)=&effect.action {
                        let mut op=op.clone();
                        let mut words:Vec<_>=args.iter().map(|&r|regs[r as usize].word).collect();
                        match &mut op {
                            crate::Control::Capture{size,..}=>self.expected_capture=Some(*size),
                            crate::Control::Item(kind)=>self.expected_capture=Some(kind.size()),
                            crate::Control::Wait{sites}=>{
                                use crate::{Location,Site};
                                let mut at=1;
                                // Read runtime strings with the same bounds and provenance
                                // checks as %s. Never expose VM addresses to the tracer.
                                let mut keep=vec![true;args.len()];
                                for site in sites {
                                    let count=site.operands();
                                    match site {
                                        Site::Break{location,..} if *location==Location::StringPointer=>{
                                            let ptr=self.regs[args[at] as usize];
                                            let name=self.string(ptr,Some(1025),mem)?;
                                            let name=std::str::from_utf8(&name).ok().map(str::trim)
                                                .filter(|s|!s.is_empty() && s.len()<=1024 && name.len()<=1024)
                                                .ok_or_else(||Error::new("C_BIND",effect.position,"Expected a NUL-terminated UTF-8 location of at most 1024 bytes."))?;
                                            *location=Location::Name(name.into());
                                            keep[at]=false;
                                        }
                                        Site::Break{location:Location::Address,..}|Site::Watch=>{
                                            let ptr=self.regs[args[at] as usize];
                                            let size=if *site==Site::Watch{words[at+1]}else{1};
                                            if !(1..=8).contains(&size) || self.check(ptr,ptr.word,size as usize)?.is_some(){
                                                return Err(Error::new("C_LOCATION_INVALID",effect.position,"Use a target address. Hardware watchpoints cover 1, 2, 4 or 8 bytes of a target object."))
                                            }
                                        }
                                        _=>{}
                                    }
                                    at+=count;
                                }
                                let mut keep=keep.into_iter();
                                words.retain(|_|keep.next().unwrap());
                            }
                            _=>{}
                        }
                        self.pending=Some((dst,Abi::UInt(8)));
                        return Ok(Step::Control{op,args:words,position:effect.position});
                    }
                    if let Action::Native(i)=effect.action {
                        let call=&p.functions[i];
                        let mut values=Vec::with_capacity(args.len());
                        for (&arg,&ty) in args.iter().zip(&call.params) {
                            let ptr=self.regs[arg as usize];
                            if ptr.capture.is_some() {return Err(Error::new("C_BOUNDS",effect.position,"Cannot pass a target_local snapshot address to a target call. Copy its value to an ordinary C object."))}
                            if matches!(ty,Abi::Pointer(_)) && ptr.word!=0 {
                                self.check(ptr,ptr.word,0)?;
                            }
                            values.push(ptr.word);
                        }
                        for slot in &mut self.captures {slot.generation=0;}
                        self.pending=Some((dst,call.returns));
                        return Ok(Step::Call{index:i,values});
                    }
                    let value=self.effect(&effect.action,args,mem).map_err(|mut e|{
                        if e.position==0 {e.position=effect.position;}
                        e
                    })?;
                    (dst,value)
                }
            };
            self.regs[dst as usize]=val;
        }
    }
}
