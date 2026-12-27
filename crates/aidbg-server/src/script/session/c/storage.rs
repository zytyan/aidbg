//! A read slice gets only a range-checked CReader. A storage-bearing
//! execution additionally gets a revocable view of the local mapping.
use super::*;
use aidbg_c::{Stream,Shared,Error};

fn failure(e:Box<dyn std::error::Error+Send+Sync>)->Error{
    Error::new("C_READ",0,e.to_string())
}
#[derive(Default)]
pub(super) struct Gate {
    paused:Mutex<bool>,
    resume:std::sync::Condvar,
    epoch:std::sync::atomic::AtomicU64,
}
impl Gate {
    pub fn set(&self,paused:bool){
        let mut guard=self.paused.lock().unwrap();
        if *guard==paused {return}
        *guard=paused;
        self.epoch.fetch_add(1,Ordering::Release);
        if !paused {self.resume.notify_all()}
    }
    fn wait(&self,cancel:&AtomicBool)->aidbg_c::Result<()>{
        let mut guard=self.paused.lock().unwrap();
        while *guard && !cancel.load(Ordering::Acquire) {
            guard=self.resume.wait_timeout(guard,Duration::from_millis(10)).unwrap().0;
        }
        if cancel.load(Ordering::Acquire){return Err(Error::new("C_CANCELLED",0,"read cancelled"))}
        Ok(())
    }
}

pub(super) struct Memory<'a> {
    pub reader:Option<&'a target::CReader>,
    pub store:Option<&'a CWindow>,
    pub output:&'a mut Output,
    pub cancel:&'a AtomicBool,
    pub gate:Option<&'a Gate>,
    pub deadline:Option<Instant>,
    pub epoch:u64,
}
impl Memory<'_>{
    fn reader(&self)->aidbg_c::Result<&target::CReader>{
        if let Some(gate)=self.gate{gate.wait(self.cancel)?}
        if self.cancel.load(Ordering::Acquire){return Err(Error::new("C_CANCELLED",0,"read cancelled"))}
        if self.deadline.is_some_and(|d|Instant::now()>=d){return Err(Error::new("C_PAUSE_TIMEOUT",0,"stop deadline expired"))}
        self.reader.ok_or_else(||failure(no_target()))
    }
}

pub(super) struct Output {
    stream:Stream,
    bytes:Vec<u8>,
    chunks:Vec<(Stream,String)>,
}
impl Default for Output{
    fn default()->Self {Self{stream:Stream::Out,bytes:vec![],chunks:vec![]}}
}
impl Output {
    pub fn write(&mut self,stream:Stream,bytes:&[u8]) {
        let switch=stream!=self.stream;
        if switch || self.bytes.len()+bytes.len()>TEXT_OUTPUT_BATCH {self.flush(switch)}
        self.stream=stream;
        self.bytes.extend_from_slice(bytes);
    }
    pub fn collect(&mut self,journal:&mut journal::Journal,final_chunk:bool)->Result<()>{
        self.flush(final_chunk);
        for (stream,text) in self.chunks.drain(..) {
            let kind=if stream==Stream::Out {"stdout"}else{"stderr"};
            journal.output(kind,&text)?;
        }
        Ok(())
    }
    fn flush(&mut self,final_chunk:bool) {
        if self.bytes.is_empty(){return}
        // putchar can split one glyph across a slice, a native call, or an
        // output page. Preserve just an incomplete tail (at most 3 bytes).
        let mut n=self.bytes.len();
        if !final_chunk {
            let start=n.saturating_sub(3);
            if let Some(i)=self.bytes[start..].iter().rposition(|b|*b>=0xc2)
                && let Err(e)=std::str::from_utf8(&self.bytes[start+i..]) && e.error_len().is_none() {
                n=start+i;
            }
        }
        if n>0 {
            self.chunks.push((self.stream,display_bytes(&self.bytes[..n])));
            self.bytes.drain(..n);
        }
    }
}
fn display_bytes(bytes:&[u8])->String {
    use std::fmt::Write;
    let mut text=String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '\n'|'\t'=>text.push(ch),
                c if c.is_control()=>{let _=write!(text,"\\x{:02x}",c as u32);}
                c=>text.push(c),
            }
        }
        for byte in chunk.invalid(){let _=write!(text,"\\x{byte:02x}");}
    }
    text
}
impl aidbg_c::Memory for Memory<'_> {
    fn epoch(&self)->u64 {self.epoch.wrapping_add(self.gate.map_or(0,|g|g.epoch.load(Ordering::Acquire)))}
    fn read(&mut self,address:u64,length:usize)->aidbg_c::Result<Vec<u8>> {
        self.reader()?.read(address,length,false).map_err(failure)?.ok_or_else(||Error::new("C_READ",0,"missing data"))
    }
    fn window(&mut self,address:u64,length:usize)->aidbg_c::Result<Option<Vec<u8>>> {
        match self.reader()?.read(address,length,true) {
            Ok(bytes)=>Ok(bytes),
            Err(e) if e.downcast_ref::<nix::errno::Errno>()==Some(&nix::errno::Errno::EFAULT)=>Ok(None),
            Err(e)=>Err(failure(e))
        }
    }
    fn gather(&mut self,address:u64,stride:usize,width:usize,count:usize)->aidbg_c::Result<Option<Vec<u8>>> {
        let mut plan=target::ReadPlan::default();
        for i in 0..count {
            let at=i.checked_mul(stride).and_then(|n|address.checked_add(n as u64))
                .ok_or_else(||Error::new("C_BOUNDS",0,"array address overflow"))?;
            plan.push(at,width).map_err(failure)?;
        }
        match self.reader()?.gather(plan) {
            Ok(bytes)=>Ok(bytes),
            Err(e) if e.downcast_ref::<nix::errno::Errno>()==Some(&nix::errno::Errno::EFAULT)=>Ok(None),
            Err(e)=>Err(failure(e))
        }
    }
    fn read_shared(&mut self,address:u64,bytes:&mut [u8])->aidbg_c::Result<()> {
        self.store.ok_or_else(denied)?.read_c(address,bytes).map_err(failure)
    }
    fn write_shared(&mut self,address:u64,bytes:&[u8])->aidbg_c::Result<()> {
        self.store.ok_or_else(denied)?.write_c(address,bytes).map_err(failure)
    }
    fn output(&mut self,stream:Stream,bytes:&[u8])->aidbg_c::Result<()> {
        self.output.write(stream,bytes);
        Ok(())
    }
    fn flush_output(&mut self,stream:Option<Stream>)->aidbg_c::Result<()> {
        if stream.is_none_or(|stream|stream==self.output.stream){self.output.flush(false)}
        Ok(())
    }
}
fn denied()->Error{Error::new("C_BOUNDS",0,"shared storage was not granted to this program")}
fn live(s:&State)->Result<&target::Live>{
    match &s.target{Some(Target::Live(t))=>Ok(t),_=>Err(error("C_SHARED_UNAVAILABLE: needs a live target"))}
}
pub(super) fn prepare(s:&mut State,tid:i32)->Result<Shared>{
    let deadline=None;
    let m=s.target_mut()?.live()?.prepare_c_storage(tid,deadline)?;
    Ok(layout(m))
}
fn layout(m:aidbg_engine::script::session::inferior::CStorage)->Shared {
    Shared{start:m.start,end:m.end,stack:m.stack,statics:m.statics,capacity:m.capacity}
}
pub(super) fn reservation(s:&State)->Option<Shared>{
    live(s).ok()?.c_reservation().map(layout)
}
pub(super) fn verify(s:&State)->Result<()>{live(s)?.verify_c_storage()}
pub(super) fn clear(s:&mut State)->Result<()>{
    if let Some(Target::Live(t))=&mut s.target{t.clear_c_storage(s.c.defs.bytes())?}
    Ok(())
}
