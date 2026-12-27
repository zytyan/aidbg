//! One ordered gather. Ranges describe this observation only. Never prefetch
//! gaps, reorder expressions, or reuse bytes for a second (possibly volatile) load.
use super::*;
use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use std::io::IoSliceMut;
use std::ops::Range;

const MAX_RANGES: usize = 256;

#[derive(Default)]
pub struct ReadPlan {
    ranges: Vec<RemoteIoVec>,
    bytes: usize,
}

impl ReadPlan {
    pub fn push(&mut self, address: u64, len: usize) -> Result<Range<usize>> {
        Target::check_read_range(address, len)?;
        let start = self.bytes;
        if len > MAX_MEMORY - start { return Err(error("read plan exceeds the maximum range")); }
        let base = usize::try_from(address)?;
        if len == 0 { return Ok(start..start); }
        if let Some(prev) = self.ranges.last_mut() && prev.base + prev.len == base {
            prev.len += len;
        } else {
            if self.ranges.len() == MAX_RANGES { return Err(error("too many memory ranges")); }
            self.ranges.push(RemoteIoVec { base, len });
        }
        self.bytes += len;
        Ok(start..self.bytes)
    }

    pub fn read(mut self, target: &Target) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.read_into(target,&mut buf)?;
        Ok(buf)
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
        self.bytes = 0;
    }

    // gather consumes ranges, including on partial transfers. Reset the plan
    // before rebuilding addresses for another observation.
    pub fn read_into(&mut self, target: &Target, buf:&mut Vec<u8>) -> Result<()> {
        buf.resize(self.bytes,0);
        if let [range] = self.ranges.as_slice() {
            return target.read_into(range.base as u64,buf);
        }
        if buf.is_empty() { return Ok(()); }
        match target {
            Target::Core(core) => {
                let mut start = 0;
                for range in &self.ranges {
                    let bytes = &mut buf[start..start + range.len];
                    core.read_at(range.base as u64, bytes)?;
                    crate::audit::memory(false, range.base as u64, bytes);
                    start += range.len;
                }
            }
            Target::Live(live) => {
                live.require_traced()?;
                gather(&mut self.ranges, buf, || live.trace.verify_identity(), |ranges, output| {
                    process_vm_readv(Pid::from_raw(live.pid), &mut [IoSliceMut::new(output)], ranges)
                })?;
            }
        }
        Ok(())
    }
}

// A short gather may end between ranges or inside one. Retry only the
// unconsumed suffix. A hole is an error, never zero-filled target memory.
fn gather(mut ranges: &mut [RemoteIoVec], mut buf: &mut [u8],
          verify: impl Fn() -> Result<()>,
          mut transfer: impl FnMut(&[RemoteIoVec], &mut [u8]) -> nix::Result<usize>) -> Result<()> {
    while !ranges.is_empty() {
        let result = transfer(ranges, buf);
        // Each successful transfer is audited below, including short gathers.
        verify()?;
        let mut n = match result {
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(0) => return Err(error("short remote read: no progress")),
            Ok(n) => n,
        };
        let mut fragments = 0;
        let bytes = n;
        while n > 0 {
            fragments += 1;
            let range = &mut ranges[0];
            let got = range.len.min(n);
            crate::audit::memory(false, range.base as u64, &buf[..got]);
            range.base += got;
            range.len -= got;
            n -= got;
            buf = &mut buf[got..];
            if range.len == 0 { ranges = &mut ranges[1..]; }
        }
        crate::audit::record(|| crate::audit::Event::ReadVector { ranges: fragments, bytes });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_reads_keep_repeats_and_skip_holes() {
        let mut p = ReadPlan::default();
        assert_eq!(p.push(100,4).unwrap(),0..4);
        assert_eq!(p.push(104,4).unwrap(),4..8);
        assert_eq!(p.push(104,4).unwrap(),8..12);
        assert_eq!(p.push(4096,1).unwrap(),12..13);
        assert_eq!(p.ranges.len(),3);
        assert!(p.push(u64::MAX,1).is_err());
        assert!(p.push(0,MAX_MEMORY).is_err());
        let mut calls = 0;
        let mut buf = [0;13];
        gather(&mut p.ranges, &mut buf, || Ok(()), |ranges, out| {
            calls += 1;
            let n = match calls {
                1 => return Err(Errno::EINTR),
                2 => { assert_eq!(ranges[0].len, 8); 10 }
                3 => { assert_eq!((ranges[0].base, ranges[0].len), (106,2)); 2 }
                _ => { assert_eq!(ranges[0].base,4096); 1 }
            };
            out[..n].fill(calls);
            Ok(n)
        }).unwrap();
        assert_eq!(&buf[9..], &[2,3,3,4]);
    }

    #[test]
    fn changed_identity_stops_gather_before_consuming_bytes() {
        let mut ranges = [RemoteIoVec { base: 100, len: 4 }];
        let transferred = std::cell::Cell::new(false);
        let failure = gather(&mut ranges, &mut [0; 4], || {
            assert!(transferred.get());
            Err(error("exited"))
        }, |_, out| {
            transferred.set(true);
            out.fill(42);
            Ok(2)
        });
        assert_eq!(failure.unwrap_err().to_string(), "exited");
        assert_eq!((ranges[0].base, ranges[0].len), (100, 4));
    }

    #[test]
    fn short_read_never_returns_an_incomplete_value() {
        for failure in [Ok(0), Err(Errno::EFAULT)] {
            let mut ranges = [RemoteIoVec { base:4095, len:4 }];
            assert!(gather(&mut ranges, &mut [0;4], || Ok(()), |r,_| {
                if r[0].base == 4095 { Ok(1) } else { failure }
            }).is_err());
            assert_eq!(ranges[0].base,4096);
        }
    }
}


// A VM read job owns no Trace, no register access and no fallback to ptrace.
// pidfd verification after each transfer rejects data from a reused PID.
#[derive(Clone)]
pub struct CReader {
    source: Arc<ReadSource>,
    reserved: Vec<Range<u64>>,
}
enum ReadSource {
    Live {pid:i32, pidfd:Option<std::os::fd::OwnedFd>, root:PathBuf, start:u64},
    Core(Arc<Core>),
}
impl Target {
    pub fn c_reader(&self)->Result<CReader>{
        match self {
            Target::Core(c)=>Ok(CReader{source:Arc::new(ReadSource::Core(c.clone())),reserved:vec![]}),
            Target::Live(t)=>{
                t.require_traced()?;
                t.verify()?;
                let mut reserved=vec![];
                if let Some(m)=t.c_reservation(){reserved.push(m.start..m.end)}
                if let Some(m)=t.scratch{reserved.push(m.range())}
                let src=ReadSource::Live{pid:t.pid,root:t.root.clone(),start:t.start,
                    pidfd:t.trace.pidfd().ok().map(|fd|fd.try_clone()).transpose()?};
                Ok(CReader{source:Arc::new(src),reserved})
            }
        }
    }
}
impl CReader {
    fn verify(&self)->Result<()> {
        if let ReadSource::Live{pidfd,root,start,..}=&*self.source {
            if let Some(fd)=pidfd {
                let mut p=libc::pollfd{fd:fd.as_raw_fd(),events:libc::POLLIN,revents:0};
                // SAFETY: one initialized descriptor kept alive by the reader.
                if Errno::result(unsafe{libc::poll(&mut p,1,0)})?==0{return Ok(())}
            }else if procfs::start_ticks(root)?==*start{return Ok(())}
            return Err(error("C_PROGRAM_STALE: target exited while reading"))
        }
        Ok(())
    }
    fn allowed(&self,at:u64,n:usize)->Result<bool>{
        Target::check_read_range(at,n)?;
        Ok(!self.reserved.iter().any(|r| at<r.end && at+n as u64>r.start))
    }
    pub fn read(&self,at:u64,n:usize,prefetch:bool)->Result<Option<Vec<u8>>>{
        if !self.allowed(at,n)? {
            if prefetch {return Ok(None)}
            return Err(error("C_BOUNDS: range overlaps debugger storage"))
        }
        let mut bytes=vec![0;n];
        if n==0{return Ok(Some(bytes))}
        match &*self.source {
            ReadSource::Core(c)=>{
                if prefetch {let len=c.read_prefix(at,&mut bytes)?; bytes.truncate(len);}
                else {c.read_at(at,&mut bytes)?;}
            }
            ReadSource::Live{pid,..}=>{
                let result=crate::trace::read_process_memory(*pid,at,&mut bytes);
                self.verify()?;
                let count=result?;
                if count!=n && !prefetch {return Err(error("short read from target"))}
                bytes.truncate(count);
            }
        }
        crate::audit::memory(false,at,&bytes);
        Ok(Some(bytes))
    }
    pub fn gather(&self,mut plan:ReadPlan)->Result<Option<Vec<u8>>>{
        let ReadSource::Live{pid,..}=&*self.source else{return Ok(None)};
        for r in &plan.ranges {if !self.allowed(r.base as u64,r.len)?{return Ok(None)}}
        let mut bytes=vec![0;plan.bytes];
        gather(&mut plan.ranges,&mut bytes,||self.verify(),|ranges,output|{
            process_vm_readv(Pid::from_raw(*pid),&mut [IoSliceMut::new(output)],ranges)
        })?;
        Ok(Some(bytes))
    }
}
