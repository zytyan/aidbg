//! VM libc. No script pointer is ever converted to a host pointer. A search
//! returns a derived register, preserving both object and frame lifetime.
use super::*;
use crate::library::{Library,parse_number};
use rustix::time::{clock_gettime,ClockId};

impl Execution {
    pub(super) fn writable(&self,dst:Register,n:usize)->Result<()> {
        let Some(i)=self.check(dst,dst.word,n)? else {
            return Err(Error::new("C_WRITE_DENIED",0,"memory operations can only write script-owned objects"));
        };
        if self.objects[i].constant {return Err(Error::new("C_WRITE_DENIED",0,"constant C object"))}
        Ok(())
    }

    fn put_bytes(&mut self,dst:Register,bytes:&[u8],mem:&mut impl Memory)->Result<()>{
        self.writable(dst,bytes.len())?;
        self.write_local(dst.word,bytes,mem)
    }

    // Never speculate across an object, a page or a volatile byte. For
    // untyped pointers a terminator can be the last byte in a readable page.
    fn chunk_size(&self,p:Register,offset:usize,max:usize)->Result<usize>{
        let addr=range(p.word,offset)?;
        if p.capture.is_some(){return Ok(max.min(self.snapshot(p,addr,1)?.len()))}
        let local=self.check(p,addr,1)?;
        let mut n=max.min(4096-(addr%4096) as usize);
        if let Some(i)=local.or_else(||p.object.map(|x|x as usize)){
            let obj=self.objects[i];
            if obj.size!=0 {n=n.min((range(obj.base,obj.size)?-addr) as usize);}
            if obj.volatile {n=1;}
        }
        Ok(n)
    }

    fn chunk(&mut self,p:Register,off:usize,n:usize,mem:&mut impl Memory)->Result<Vec<u8>>{
        let ptr=Register{word:range(p.word,off)?,..p};
        // The end of a core segment need not be page aligned. Only the
        // first byte is required here. A short prefix may already contain
        // the terminator, a match, or the first unequal byte.
        if n>1 && ptr.capture.is_none() && self.check(ptr,ptr.word,n)?.is_none() {
            self.stats.remote_reads+=1;
            if let Some(bytes)=mem.window(ptr.word,n)? && !bytes.is_empty(){
                self.stats.remote_bytes+=bytes.len() as u64;
                return Ok(bytes)
            }
            self.stats.fallback_reads+=1;
            return self.remote(ptr.word,1,mem)
        }
        self.block_read(ptr,n,None,mem)
    }

    fn scan(&mut self,p:Register,max:usize,mem:&mut impl Memory)->Result<(Vec<u8>,bool)>{
        let mut buf=Vec::new();
        while buf.len()<max {
            let n=self.chunk_size(p,buf.len(),(max-buf.len()).min(256))?;
            let bytes=self.chunk(p,buf.len(),n,mem)?;
            if let Some(end)=memchr::memchr(0,&bytes){
                buf.extend_from_slice(&bytes[..end]);
                return Ok((buf,true))
            }
            buf.extend_from_slice(&bytes);
        }
        Ok((buf,false))
    }

    pub(super) fn string(&mut self,p:Register,precision:Option<usize>,mem:&mut impl Memory)->Result<Vec<u8>>{
        let (bytes,nul)=self.scan(p,precision.unwrap_or(4096),mem)?;
        if !nul && precision.is_none(){
            return Err(Error::new("C_STRING",0,"missing string terminator within 4096 bytes, use a bounded %.Ns conversion"))
        }
        Ok(bytes)
    }

    fn cstr(&mut self,p:Register,bound:Option<usize>,mem:&mut impl Memory)->Result<Vec<u8>>{
        let (bytes,nul)=self.scan(p,bound.unwrap_or(WINDOW).min(WINDOW),mem)?;
        if !nul && bound.is_none_or(|n|n>WINDOW){
            return Err(Error::new("C_STRING",0,"missing string terminator within 64 KiB. Use strnlen with a smaller bound."))
        }
        Ok(bytes)
    }

    fn compare(&mut self,a:Register,b:Register,max:usize,mem:&mut impl Memory)->Result<u64>{
        let mut off=0;
        while off<max.min(WINDOW) {
            let n=self.chunk_size(a,off,(max-off).min(256))?;
            let n=self.chunk_size(b,off,n)?;
            let left=self.chunk(a,off,n,mem)?;
            let right=self.chunk(b,off,left.len(),mem)?;
            for (&x,&y) in left.iter().zip(&right) {
                if x==0 || x!=y {return Ok((i32::from(x)-i32::from(y)) as u64)}
            }
            off+=right.len();
        }
        if max>WINDOW {return Err(Error::limit("string comparison exceeds 64 KiB"))}
        Ok(0)
    }

    fn search(&mut self,p:Register,byte:u8,limit:Option<usize>,mem:&mut impl Memory)->Result<Register>{
        let mut off=0;
        let max=limit.unwrap_or(usize::MAX);
        while off<max.min(WINDOW){
            let n=self.chunk_size(p,off,(max-off).min(256))?;
            let bytes=self.chunk(p,off,n,mem)?;
            let hit=if limit.is_some(){memchr::memchr(byte,&bytes)}else{memchr::memchr2(byte,0,&bytes)};
            if let Some(i)=hit {
                if bytes[i]!=byte {return Ok(Register::raw(0))}
                return self.offset(p,(off+i) as u64,1,false,false)
            }
            off+=bytes.len();
        }
        if max>WINDOW {return Err(Error::limit("string or memory search exceeds 64 KiB"))}
        Ok(Register::raw(0))
    }

    fn copy_string(&mut self,op:Library,dst:Register,src:Register,n:usize,mem:&mut impl Memory)->Result<Register>{
        let bounded=op==Library::Strncpy;
        if bounded && n==0 {return Ok(dst)}
        if bounded && n>WINDOW {return Err(Error::limit("strncpy exceeds 64 KiB"))}
        self.writable(dst,if bounded {n}else{1})?;
        let base=if op==Library::Strcat {self.cstr(dst,None,mem)?.len()}else{0};
        let mut bytes=self.cstr(src,bounded.then_some(n),mem)?;
        let read=if bounded {n.min(bytes.len()+1)}else{bytes.len()+1};
        if bounded {bytes.resize(n,0)}else{bytes.push(0)}
        let total=base+bytes.len();
        self.writable(dst,total)?;
        if src.word<range(dst.word,total)? && dst.word<range(src.word,read)? {
            return Err(Error::new("C_BOUNDS",0,"overlapping string copy. Use memmove."))
        }
        self.write_local(range(dst.word,base)?,&bytes,mem)?;
        Ok(dst)
    }

    pub(super) fn library(&mut self,op:Library,args:&[u16],mem:&mut impl Memory)->Result<Register>{
        use Library::*;
        let arg=|i:usize|args.get(i).map(|&r|self.regs[r as usize]).unwrap_or_default();
        let (a,b,c)=(arg(0),arg(1),arg(2));
        let x=a.word;
        let value=match op {
            Strlen|Strnlen=>self.cstr(a,(op==Strnlen).then_some(b.word as usize),mem)?.len() as u64,
            Strcmp|Strncmp=>self.compare(a,b,if op==Strncmp {c.word as usize}else{usize::MAX},mem)?,
            Memchr|Strchr=>return self.search(a,b.word as u8,(op==Memchr).then_some(c.word as usize),mem),
            Strrchr|Strstr=>{
                let pos=if op==Strrchr {
                    let text=self.cstr(a,None,mem)?;
                    if b.word as u8==0 {Some(text.len())}else{memchr::memrchr(b.word as u8,&text)}
                }else{
                    let needle=self.cstr(b,None,mem)?;
                    if needle.is_empty(){return Ok(a)}
                    memchr::memmem::find(&self.cstr(a,None,mem)?,&needle)
                };
                if let Some(index)=pos {return self.offset(a,index as u64,1,false,false)}
                0
            }
            Strcpy|Strncpy|Strcat=>return self.copy_string(op,a,b,c.word as usize,mem),
            Atoi|Strtol|Strtoul=>{
                let base=if op==Atoi {10}else{c.word as u32};
                if base!=0 && !(2..=36).contains(&base){return Err(Error::new("C_RANGE",0,"use base 0 or 2 through 36"))}
                let (value,len)=parse_number(&self.cstr(a,None,mem)?,base,op!=Strtoul);
                if op!=Atoi && b.word!=0 {
                    if a.capture.is_some(){return Err(bounds("cannot store a frame reference through endptr"))}
                    self.put_bytes(b,&range(x,len)?.to_le_bytes(),mem)?;
                }
                if op==Atoi {value as i32 as u64}else{value}
            }
            Time=>{
                let sec=clock_gettime(ClockId::Realtime).tv_sec;
                if x!=0 {self.put_bytes(a,&sec.to_le_bytes(),mem)?;}
                sec as u64
            }
            Clock=>{
                let id=match x {
                    0=>ClockId::Realtime,1=>ClockId::Monotonic,
                    _=>return Err(Error::unsupported(0,"use CLOCK_REALTIME or CLOCK_MONOTONIC")),
                };
                let now=clock_gettime(id);
                let mut bytes=[0;16];
                bytes[..8].copy_from_slice(&now.tv_sec.to_le_bytes());
                bytes[8..].copy_from_slice(&now.tv_nsec.to_le_bytes());
                self.put_bytes(b,&bytes,mem)?;
                0
            }
            Nanosleep=>{
                let ts=self.block_read(a,16,None,mem)?;
                let sec=u64::from_le_bytes(ts[..8].try_into().unwrap());
                let ns=u64::from_le_bytes(ts[8..].try_into().unwrap());
                if sec>10 || ns>=1_000_000_000 || sec==10 && ns!=0 {
                    return Err(Error::new("C_RANGE",0,"nanosleep requires 0..10 seconds and tv_nsec in 0..999999999"))
                }
                // A successful nanosleep does not modify rem. Cancellation
                // terminates the script instead of simulating target signals.
                sec*1_000_000_000+ns
            }
            Sleep(_)=>return Err(Error::internal("sleep was not lowered to a suspension")),
            Character(class)=>class.apply(x),
            Swap(16)=>(x as u16).swap_bytes() as u64,
            Swap(32)=>(x as u32).swap_bytes() as u64,
            Swap(_)=>x.swap_bytes(),
            Popcount=>x.count_ones() as u64,
            Clz(_)|Ctz if x==0=>return Err(Error::new("C_RANGE",0,"clz and ctz require a nonzero input")),
            Clz(32)=>(x as u32).leading_zeros() as u64,
            Clz(_)=>x.leading_zeros() as u64,
            Ctz=>x.trailing_zeros() as u64,
            Abs(bits)=>{
                let value=(x as i64).unsigned_abs();
                if value>=1<<(bits-1) {return Err(Error::new("C_RANGE",0,"absolute value overflows signed result"))}
                value
            }
            Math(f,single)=>f.apply(x,single),
            IsNan=>f64::from_bits(x).is_nan() as u64,
            IsInf=>f64::from_bits(x).is_infinite() as u64,
            IsFinite=>f64::from_bits(x).is_finite() as u64,
            Infinity=>f32::INFINITY.to_bits() as u64,
            Nan=>f32::NAN.to_bits() as u64,
        };
        Ok(Register::raw(value))
    }
}
