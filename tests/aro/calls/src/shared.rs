// Test-only setup on our own child. The one copied pathname belongs to
// mapping setup. The script's data is never staged in target scratch.
use aidbg_engine::script::session::target::{Live,api::{AllocateArgs,FreeArgs,MemoryAction}};
use aidbg_model::VAddr;
use aro_pipeline::Result;
use std::{ffi::CString,fs::File,io,os::{fd::{AsRawFd,FromRawFd},unix::fs::MetadataExt},ptr::NonNull};

fn fail(point:&str) -> bool {
    std::env::var("AIDBG_MVP_DENY").unwrap_or_default().split(',').any(|s|s==point)
}

fn errno(word:u64) -> io::Result<u64> {
    let signed=word as i64;
    if (-4095..0).contains(&signed) {Err(io::Error::from_raw_os_error(-signed as i32))}
    else {Ok(word)}
}

fn open_in_fixture(live:&mut Live,path:&str) -> Result<io::Result<u64>> {
    let tid=live.pid;
    let path=CString::new(path)?;
    let bytes=path.as_bytes_with_nul();
    let size=bytes.len() as u64;
    let addr=live.memory_operation(tid, MemoryAction::Allocate(AllocateArgs{tid,size,prot:None}))?;
    let opened=(|| -> Result<_> {
        live.trace.write_memory(addr,bytes)?;
        let fd=live.syscall(tid,libc::SYS_openat as u64,&[
            libc::AT_FDCWD as u64,addr,(libc::O_RDWR|libc::O_CLOEXEC) as u64,0])?;
        Ok(errno(fd))
    })();
    if let Err(e)=live.memory_operation(tid,MemoryAction::Free(FreeArgs{tid,address:VAddr(addr),size})) {
        if let Ok(Ok(fd))=opened {let _=live.syscall(tid,libc::SYS_close as u64,&[fd]);}
        return Err(e);
    }
    opened
}

struct Backing {
    file:File,
    path:String,
    name:Option<tempfile::TempPath>,
}

impl Backing {
    fn create(named:bool) -> io::Result<Self> {
        if named {
            if fail("shm") {return Err(io::Error::from_raw_os_error(libc::EACCES));}
            let (file,name)=tempfile::Builder::new().prefix("aidbg-call-").tempfile_in("/dev/shm")?.into_parts();
            return Ok(Self{file,path:name.to_str().unwrap().into(),name:Some(name)});
        }
        if fail("memfd") {return Err(io::Error::from_raw_os_error(libc::ENOSYS));}
        let fd=unsafe {libc::memfd_create(c"aidbg-call".as_ptr(),libc::MFD_CLOEXEC)};
        if fd<0 {return Err(io::Error::last_os_error());}
        let file=unsafe {File::from_raw_fd(fd)};
        let path=format!("/proc/{}/fd/{fd}",std::process::id());
        Ok(Self{file,path,name:None})
    }
}

pub struct Mapping {
    host:NonNull<u32>,
    pub remote:u64,
    size:usize,
    pub backend:&'static str,
}

impl Mapping {
    pub fn create(live:&mut Live) -> Result<Option<Self>> {
        // First page is the C stack, second page holds static storage.
        let size=2*usize::try_from(unsafe {libc::sysconf(libc::_SC_PAGESIZE)})?;
        let tid=live.pid;
        for (backend,named) in [("memfd",false),("shm",true)] {
            let backing=match Backing::create(named) {
                Ok(b)=>b,
                Err(e)=>{eprintln!("{backend} create: {e}");continue;}
            };
            if let Err(e)=backing.file.set_len(size as u64) {
                eprintln!("{backend} resize: {e}");continue;
            }
            let local=unsafe {libc::mmap(std::ptr::null_mut(),size,libc::PROT_READ|libc::PROT_WRITE,
                                           libc::MAP_SHARED,backing.file.as_raw_fd(),0)};
            if local==libc::MAP_FAILED {
                eprintln!("{backend} local map: {}",io::Error::last_os_error());continue;
            }
            let mut mapping=Self{host:NonNull::new(local.cast()).ok_or("null mapping")?,remote:0,size,backend};
            let opened=if !named && fail("procfd") {Err(io::Error::from_raw_os_error(libc::EACCES))}
                else {open_in_fixture(live,&backing.path)?};
            let fd=match opened {
                Ok(fd)=>fd,
                Err(e)=>{eprintln!("{backend} target open: {e}");continue;}
            };
            // On either path close both descriptors and unlink the name as
            // soon as the views exist. Test a failure *after* opening the fd.
            let mapped=if !named && fail("map") {Ok((-libc::ENOMEM) as u64)} else {
                live.syscall(tid,libc::SYS_mmap as u64,&[0,size as u64,
                    (libc::PROT_READ|libc::PROT_WRITE) as u64,libc::MAP_SHARED as u64,fd,0])
            };
            let closed=live.syscall(tid,libc::SYS_close as u64,&[fd]).and_then(|r|Ok(errno(r)?));
            let addr=errno(mapped?);
            if let Err(e)=closed {
                if let Ok(a)=addr {let _=unmap(live,a,size);}
                return Err(e);
            }
            mapping.remote=match addr {
                Ok(addr)=>addr,
                Err(e)=>{eprintln!("{backend} target map: {e}");continue;}
            };
            let check=(|| -> Result<()> {
                if let Some(name)=backing.name {
                    name.close()?;
                    if std::path::Path::new(&backing.path).try_exists()? {
                        return Err("shared file still named after map".into());
                    }
                }
                let file=backing.file.metadata()?;
                let a=identity(std::process::id(),local as u64,size)?;
                let b=identity(tid as u32,mapping.remote,size)?;
                if a!=b || a.1!=file.ino() || a.0!=(libc::major(file.dev()),libc::minor(file.dev())) {
                    return Err("the two views are not the same backing".into());
                }
                println!("backend={backend} local={local:p} target={:#x} size={size} shared_inode={}",mapping.remote,a.1);
                Ok(())
            })();
            if let Err(e)=check {mapping.close(live)?;return Err(e);}
            return Ok(Some(mapping));
        }
        Ok(None)
    }

    pub fn page(&self)->usize {self.size/2}

    fn slot(&self,addr:u64)->Result<*mut u32> {
        let off=addr.checked_sub(self.remote).ok_or("below shared memory")? as usize;
        if off%4!=0 || off>=self.size {return Err("invalid slot".into());}
        Ok(unsafe {self.host.as_ptr().add(off/4)})
    }

    pub fn read(&self,addr:u64)->Result<u32> {
        Ok(unsafe {self.slot(addr)?.read_volatile()})
    }

    pub fn write(&mut self,addr:u64,value:u32)->Result<()> {
        unsafe {self.slot(addr)?.write_volatile(value);}
        Ok(())
    }

    pub fn close(&mut self,live:&mut Live)->Result<()> {
        live.require_idle_call()?;
        if self.remote!=0 {
            unmap(live,self.remote,self.size)?;
            self.remote=0;
        }
        if self.size!=0 {
            if unsafe {libc::munmap(self.host.as_ptr().cast(),self.size)}!=0 {
                return Err(io::Error::last_os_error().into());
            }
            self.size=0;
        }
        Ok(())
    }
}

fn unmap(live:&mut Live,addr:u64,size:usize)->Result<()> {
    errno(live.syscall(live.pid,libc::SYS_munmap as u64,&[addr,size as u64])?)?;
    Ok(())
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if self.size!=0 {unsafe {libc::munmap(self.host.as_ptr().cast(),self.size);}}
    }
}

fn identity(pid:u32,address:u64,size:usize)->Result<((u32,u32),u64)> {
    let maps=std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    for line in maps.lines() {
        let mut parts=line.split_ascii_whitespace();
        let range=parts.next().ok_or("range")?;
        if range!=format!("{:x}-{:x}",address,address+size as u64) {continue;}
        if parts.next()!=Some("rw-s") || parts.next()!=Some("00000000") {break;}
        let (major,minor)=parts.next().and_then(|s|s.split_once(':')).ok_or("dev")?;
        return Ok(((u32::from_str_radix(major,16)?,u32::from_str_radix(minor,16)?),
                   parts.next().ok_or("inode")?.parse()?));
    }
    Err("no exact rw-s mapping at offset zero".into())
}
