//! A single shared reservation belongs to a live address space. Only the
//! setup pathname crosses ptrace. Shared objects have target addresses.
//! No Rust reference into this mapping survives an access, let alone a call.
use super::{Live,DEADLINE};
use crate::{Result,audit::{self,Event},error,modules};
use nix::libc;
use std::sync::{Arc,Mutex,TryLockError,atomic::{AtomicBool,Ordering}};
use std::{ffi::CString,fs::File,io,os::{fd::{AsRawFd,FromRawFd},unix::fs::MetadataExt},
          path::Path,ptr::NonNull,time::Instant};

const PAGES:usize=5;
const DATA:[usize;2]=[1,3];
const RW:i32=libc::PROT_READ|libc::PROT_WRITE;

#[derive(Clone,Copy,Debug)]
pub struct CStorage{
    pub start:u64,
    pub stack:u64,
    pub statics:u64,
    pub capacity:usize,
    pub end:u64,
}

struct Backing{
    file:File,
    path:CString,
    name:Option<tempfile::TempPath>,
}

#[cfg(test)]
thread_local!{static DENY:std::cell::RefCell<String>=const{std::cell::RefCell::new(String::new())};}

fn denied(_stage:&str)->bool{
    #[cfg(test)]
    return DENY.with_borrow(|names|names.split(',').any(|n|n==_stage));
    #[cfg(not(test))]
    false
}

impl Backing {
    fn create(named:bool,len:usize)->io::Result<Self>{
        let backing=if named {
            if denied("shm"){return Err(io::Error::from_raw_os_error(libc::EACCES))}
            let (file,name)=tempfile::Builder::new().prefix("aidbg-c-").tempfile_in("/dev/shm")?.into_parts();
            let path=CString::new(name.as_os_str().as_encoded_bytes())?;
            Self{file,path,name:Some(name)}
        }else{
            if denied("memfd"){return Err(io::Error::from_raw_os_error(libc::ENOSYS))}
            // SAFETY: static NUL-terminated name and valid flags.
            let fd=unsafe{libc::memfd_create(c"aidbg-c".as_ptr(),libc::MFD_CLOEXEC|libc::MFD_ALLOW_SEALING)};
            if fd<0{return Err(io::Error::last_os_error())}
            let path=CString::new(format!("/proc/{}/fd/{fd}",std::process::id()))?;
            // SAFETY: memfd_create transferred a new open descriptor.
            Self{file:unsafe{File::from_raw_fd(fd)},path,name:None}
        };
        backing.file.set_len(len as u64)?;
        let fd=backing.file.as_raw_fd();
        // Reserve tmpfs space before first touch, even on the named fallback.
        // SAFETY: both calls operate on the owned file within its length.
        let rc=unsafe{libc::posix_fallocate(fd,0,len as libc::off_t)};
        if rc!=0{return Err(io::Error::from_raw_os_error(rc))}
        if !named && unsafe{libc::fcntl(fd,libc::F_ADD_SEALS,libc::F_SEAL_GROW|libc::F_SEAL_SHRINK|libc::F_SEAL_SEAL)}<0{
            return Err(io::Error::last_os_error())
        }
        Ok(backing)
    }
}

// The ptrace owner keeps the remote mapping, descriptors and controls.
// Jobs can only touch these two local data pages through checked operations.
struct Pages {
    host:NonNull<u8>,
    page:usize,
}
// SAFETY: mmap has no thread affinity. The pointer stays in Pages, which is
// exclusively borrowed under a mutex for every host access and munmapped
// only after the last owner is gone. No references into the pages escape.
unsafe impl Send for Pages {}

#[derive(Clone)]
pub struct CWindow {
    pages:Arc<Mutex<Pages>>,
    remote:u64,
    cancelled:Arc<AtomicBool>,
}

pub(in crate::script::session) struct Mapping{
    pages:Arc<Mutex<Pages>>,
    remote:u64,
    dev:u64,
    inode:u64,
    page:usize,
    backend:&'static str,
    isolated:bool,
}

impl Drop for Pages{
    fn drop(&mut self){
        // SAFETY: local mapping is owned solely by this object.
        unsafe{libc::munmap(self.host.as_ptr().cast(),self.page*PAGES);}
    }
}

impl Mapping {
    fn new(file:&File,page:usize,backend:&'static str)->io::Result<Self>{
        let meta=file.metadata()?;
        // SAFETY: PROT_NONE initially reserves the entire extent of this file.
        let ptr=unsafe{libc::mmap(std::ptr::null_mut(),page*PAGES,libc::PROT_NONE,libc::MAP_SHARED,file.as_raw_fd(),0)};
        if ptr==libc::MAP_FAILED{return Err(io::Error::last_os_error())}
        let Some(host)=NonNull::new(ptr.cast()) else {
            unsafe{libc::munmap(ptr,page*PAGES);}
            return Err(io::Error::other("null C mapping"))
        };
        let pages=Arc::new(Mutex::new(Pages{host,page}));
        let mapping=Self{pages,remote:0,dev:meta.dev(),inode:meta.ino(),page,backend,isolated:false};
        for i in DATA{
            // SAFETY: page-aligned and fully contained in this mapping.
            if unsafe{libc::mprotect(ptr.add(i*page),page,RW)}!=0{return Err(io::Error::last_os_error())}
        }
        Ok(mapping)
    }

    fn layout(&self)->CStorage{
        let page=self.page as u64;
        CStorage{start:self.remote,stack:self.remote+page,statics:self.remote+page*3,
                 capacity:self.page,end:self.remote+page*PAGES as u64}
    }

    fn check(&self,root:&Path,base:u64)->Result<()>{
        let entries=modules::map_entries(root)?;
        for i in 0..PAGES{
            let offset=(i*self.page) as u64;
            let first=base+offset;
            let perms=if DATA.contains(&i){"rw-s"}else{"---s"};
            if !entries.iter().any(|(b,m)|b.major==libc::major(self.dev) && b.minor==libc::minor(self.dev)
                && b.inode==self.inode && m.start==first && m.end==first+self.page as u64
                && m.offset==offset && m.perms==perms) {
                return Err(error(format!("C mapping identity or permission changed at {first:#x}. The address will not be reused.")))
            }
        }
        Ok(())
    }

}

impl Pages {
    fn view(&self,remote:u64,address:u64,len:usize)->Result<*mut u8>{
        let offset=address.checked_sub(remote).ok_or("address below C mapping")? as usize;
        if !DATA.contains(&(offset/self.page)) || len>self.page-offset%self.page{
            return Err(error("C shared access outside the data pages"))
        }
        // SAFETY: offset lies in a mapped data page and len fits that page.
        Ok(unsafe{self.host.as_ptr().add(offset)})
    }
}

impl CWindow {
    fn access(&self)->Result<std::sync::MutexGuard<'_,Pages>> {
        let guard=self.pages.try_lock().map_err(|_|error("C_STORAGE_BUSY: shared access has not settled"))?;
        if self.cancelled.load(Ordering::Acquire) {return Err(error("C_CANCELLED: shared access revoked"))}
        Ok(guard)
    }
    // Called after cancellation. Either a prior access still holds the
    // guard, or any later access must see the revocation inside the guard.
    pub fn idle(&self)->bool {
        !matches!(self.pages.try_lock(),Err(TryLockError::WouldBlock))
    }
    pub fn read_c(&self,address:u64,bytes:&mut [u8])->Result<()>{
        let pages=self.access()?;
        let ptr=pages.view(self.remote,address,bytes.len())?;
        for (i,value) in bytes.iter_mut().enumerate(){
            // SAFETY: the full range is checked while the guard pins the data pages.
            *value=unsafe{ptr.add(i).read_volatile()};
        }
        Ok(())
    }
    pub fn write_c(&self,address:u64,bytes:&[u8])->Result<()>{
        let pages=self.access()?;
        let ptr=pages.view(self.remote,address,bytes.len())?;
        for (i,&value) in bytes.iter().enumerate(){
            // SAFETY: same bounds as read_c. No host references to the page.
            unsafe{ptr.add(i).write_volatile(value);}
        }
        Ok(())
    }
}

fn record(tid:i32,backend:&'static str,state:&'static str,start:u64,bytes:usize,at:Instant,detail:Option<String>){
    audit::record(||Event::CMapping{tid,backend,state,start,bytes,elapsed_us:at.elapsed().as_micros() as u64,detail});
}

// Only a completed syscall with an errno can authorize a second attempt.
// Lost stops, identity changes and incomplete teardown are terminal.
#[derive(Debug)]
struct Capability(&'static str,io::Error);
impl std::fmt::Display for Capability{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"{}: {}",self.0,self.1)}
}
impl std::error::Error for Capability{}
fn status(stage:&'static str,word:u64)->Result<u64>{
    if (-4095..0).contains(&(word as i64)){
        return Err(Capability(stage,io::Error::from_raw_os_error(-(word as i32))).into())
    }
    Ok(word)
}

struct Setup<'a>{
    live:&'a mut Live,tid:i32,site:u64,deadline:Instant,
    temporary:Option<u64>,fd:Option<u64>,reservation:Option<u64>,size:u64,
}

impl Setup<'_>{
    fn invoke(&mut self,stage:&'static str,nr:libc::c_long,args:&[u64])->Result<u64>{
        if Instant::now()>=self.deadline{return Err(error("PAUSE_TIMEOUT during shared mapping setup"))}
        status(stage,self.live.raw_syscall(self.tid,self.site,nr as u64,args)?)
    }
    fn map(&mut self,file:&mut Backing,map:&mut Mapping)->Result<()>{
        let bytes=file.path.as_bytes_with_nul();
        if bytes.len()>map.page{return Err(error("shared file path too long"))}
        let path=self.invoke("path mmap",libc::SYS_mmap,&[0,map.page as u64,RW as u64,
            (libc::MAP_PRIVATE|libc::MAP_ANONYMOUS) as u64,u64::MAX,0])?;
        self.temporary=Some(path);
        self.live.trace.write_memory(path,bytes)?;
        let mut flags=libc::O_CLOEXEC|libc::O_NONBLOCK|libc::O_NOCTTY|libc::O_RDWR;
        if file.name.is_some(){flags|=libc::O_NOFOLLOW}
        else if denied("procfd"){return Err(Capability("openat",io::Error::from_raw_os_error(libc::EACCES)).into())}
        let fd=self.invoke("openat",libc::SYS_openat,&[libc::AT_FDCWD as u64,path,flags as u64,0])?;
        self.fd=Some(fd);
        if let Some(name)=file.name.take(){name.close()?;}
        let opened=std::fs::metadata(self.live.root.join(format!("fd/{fd}")))?;
        if opened.ino()!=map.inode || opened.dev()!=map.dev || opened.len()!=self.size || denied("identity"){
            return Err(error("target opened a different file or shared file changed"))
        }
        if file.path.as_bytes().starts_with(b"/proc/") && denied("map"){
            return Err(Capability("shared mmap",io::Error::from_raw_os_error(libc::ENOMEM)).into())
        }
        let start=self.invoke("shared mmap",libc::SYS_mmap,&[0,self.size,libc::PROT_NONE as u64,libc::MAP_SHARED as u64,fd,0])?;
        self.reservation=Some(start);
        self.invoke("DONTFORK",libc::SYS_madvise,&[start,self.size,libc::MADV_DONTFORK as u64])?;
        for i in DATA {
            self.invoke("data mprotect",libc::SYS_mprotect,&[start+(i*map.page) as u64,map.page as u64,RW as u64])?;
            if denied("protect"){return Err(Capability("data mprotect",io::Error::from_raw_os_error(libc::EPERM)).into())}
        }
        map.remote=start;
        self.live.verify()?;
        map.check(&self.live.root,start)
    }

    fn finish(mut self,mut result:Result<()>)->Result<()>{
        let mut cleanup=|stage,nr:libc::c_long,args:&[u64],result:&mut Result<()>|{
            let call=self.live.raw_syscall(self.tid,self.site,nr as u64,args).and_then(|r|status(stage,r));
            if let Err(e)=call{
                let before=result.as_ref().err().map_or(String::new(),|v|format!("{v}. "));
                *result=Err(error(format!("{before}{stage} cleanup failed: {e}")));
            }
        };
        if let Some(fd)=self.fd.take(){cleanup("close",libc::SYS_close,&[fd],&mut result)}
        if let Some(path)=self.temporary.take(){cleanup("path munmap",libc::SYS_munmap,&[path,self.size/PAGES as u64],&mut result)}
        if result.is_err() && let Some(start)=self.reservation.take(){
            cleanup("shared munmap",libc::SYS_munmap,&[start,self.size],&mut result)
        }
        result
    }
}

impl Live {
    /// The reservation stays protected even when the next script uses only
    /// integers as addresses, or the previous invocation was isolated.
    pub fn c_reservation(&self)->Option<CStorage>{
        self.c_mapping.as_ref().map(Mapping::layout)
    }
    fn mapping(&self)->Result<&Mapping>{
        self.c_mapping.as_ref().ok_or_else(||error("C_SHARED_UNAVAILABLE: no live mapping"))
    }
    pub fn verify_c_storage(&self)->Result<()>{
        self.verify()?;
        let m=self.mapping()?;
        if m.isolated{return Err(error("C_SHARED_UNAVAILABLE: isolated after an uncertain call or cleanup. Do not reuse these pointers."))}
        m.check(&self.root,m.remote)
    }
    // Mapping and unmapping are process operations. Borrow a safe stop
    // only under the freeze, never as the caller for a user function.
    fn mapping_thread(&self)->Result<i32>{
        self.tids().into_iter().find(|&tid|self.injection_stop(tid).is_ok())
            .ok_or_else(||error("no safe thread for C mapping"))
    }
    pub fn prepare_c_storage(&mut self,deadline:Option<Instant>)->Result<CStorage>{
        self.check_c_control(true)?;
        if self.c_mapping.is_some(){
            self.verify_c_storage()?;
            return Ok(self.mapping()?.layout())
        }
        if !self.auto_scratch && self.scratch.is_none(){
            return Err(error("C_SHARED_UNAVAILABLE: scratchpad disabled. Shared C objects require a target started or attached with scratchpad enabled."))
        }
        let deadline=deadline.unwrap_or_else(||Instant::now()+DEADLINE);
        let page=usize::try_from(unsafe{libc::sysconf(libc::_SC_PAGESIZE)})?;
        if !page.is_power_of_two() || !(4096..=65536).contains(&page){return Err(error("unsupported C page size"))}
        let len=page*PAGES;
        let mut failures=vec![];
        for (backend,named) in [("memfd",false),("shm",true)] {
            let at=Instant::now();
            let mut tid=self.pid;
            let attempt=(||->Result<CStorage>{
                let mut backing=Backing::create(named,len).map_err(|e|Capability("create or reserve",e))?;
                let mut mapping=Mapping::new(&backing.file,page,backend).map_err(|e|Capability("local mapping",e))?;
                let base=mapping.pages.lock().map_err(|_|error("shared initialization failed"))?.host.as_ptr() as u64;
                mapping.check(Path::new("/proc/self"),base)?;
                // No other thread can reuse our descriptor or fork between
                // opening the backing and installing MADV_DONTFORK.
                self.with_frozen_until(deadline,|live|{
                    tid=live.mapping_thread()?;
                    live.validate_caller(tid)?;
                    let site=live.vdso_syscall()?;
                    let mut setup=Setup{live,tid,site,deadline,temporary:None,fd:None,reservation:None,size:len as u64};
                    let result=setup.map(&mut backing,&mut mapping);
                    setup.finish(result)?;
                    let layout=mapping.layout();
                    live.c_mapping=Some(mapping);
                    Ok(layout)
                })
            })();
            match attempt{
                Ok(layout)=>{
                    record(tid,backend,"mapped",layout.start,len,at,None);
                    return Ok(layout)
                }
                Err(e)=>{
                    let retry=e.is::<Capability>();
                    record(tid,backend,if retry{"unavailable"}else{"failed"},0,len,at,Some(e.to_string()));
                    failures.push(format!("{backend} {e}"));
                    if !retry{break}
                }
            }
        }
        Err(error(format!("C_SHARED_UNAVAILABLE: {}. No user function dispatched.",failures.join(". "))))
    }

    pub fn c_window(&self,cancelled:Arc<AtomicBool>)->Result<CWindow> {
        let m=self.mapping()?;
        if m.isolated{return Err(error("C_SHARED_UNAVAILABLE: mapping quarantined"))}
        Ok(CWindow{pages:m.pages.clone(),remote:m.remote,cancelled})
    }
    pub fn clear_c_storage(&mut self,length:usize)->Result<()>{
        if self.c_mapping.is_none(){return Ok(())}
        self.require_idle_call()?;
        self.verify_c_storage()?;
        let m=self.mapping()?;
        if length>m.page{return Err(error("invalid C static range"))}
        let at=Instant::now();
        let layout=m.layout();
        let backend=m.backend;
        self.c_window(Arc::new(AtomicBool::new(false)))?.write_c(layout.statics,&vec![0;length])?;
        record(self.pid,backend,"cleared",layout.statics,length,at,None);
        Ok(())
    }
    pub fn quarantine_c_storage(&mut self){
        if let Some(m)=self.c_mapping.as_mut(){
            m.isolated=true;
            record(self.pid,m.backend,"isolated",m.remote,PAGES*m.page,Instant::now(),None);
        }
    }
    pub(in crate::script::session) fn release_c_storage(&mut self)->Result<()>{
        let Some(m)=self.c_mapping.take() else{return Ok(())};
        let at=Instant::now();
        let size=PAGES*m.page;
        if self.trace.threads.is_empty(){
            record(self.pid,m.backend,"target_gone",m.remote,size,at,None);
            return Ok(())
        }
        let release=if m.isolated{Err(error("a native call did not settle"))}else{
            self.with_frozen(|live|{
                let tid=live.mapping_thread()?;
                let site=live.vdso_syscall()?;
                m.check(&live.root,m.remote)?;
                status("munmap",live.raw_syscall(tid,site,libc::SYS_munmap as u64,&[m.remote,size as u64])?)?;
                Ok(())
            })
        };
        record(self.pid,m.backend,if release.is_ok(){"released"}else{"retained"},m.remote,size,at,release.as_ref().err().map(ToString::to_string));
        release.map_err(|e|error(format!("C mapping {:#x} ({size} bytes) could not be released safely: {e}",m.remote)))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{io::{Read,Write},process::{Command,Stdio},fs};

    #[test]
    #[ignore="requires ptrace of our own child and /dev/shm"]
    fn shared_backends()->Result<()>{
        for (deny,want) in [("","memfd"),("memfd","shm"),("procfd","shm"),("map","shm"),
                            ("memfd,shm",""),("identity",""),("protect","")]{
            DENY.with_borrow_mut(|names|*names=deny.into());
            let mut child=Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
            let mut stdin=child.stdin.take().unwrap();
            let mut stdout=child.stdout.take().unwrap();
            let pid=child.id() as i32;
            let mut check=||->Result<()> {
                let mut buf=[0u8;1];
                stdin.write_all(b"?")?;
                stdout.read_exact(&mut buf)?;
                assert_eq!(buf,*b"?");
                Ok(())
            };
            check()?;
            let mut live=Live::attach(pid)?;
            // Initial attach owns its stop. Setup cannot borrow it or
            // silently resume it on behalf of the storage request.
            assert!(live.prepare_c_storage(None).unwrap_err().to_string().contains("C_CONTROL_BUSY"));
            live.resume_initial()?;
            check()?;
            let maps=||fs::read_to_string(format!("/proc/{pid}/maps"));
            let descriptors=||fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count();
            let before=maps()?;
            let count=descriptors();
            let result=live.prepare_c_storage(None);
            assert_eq!(descriptors(),count,"{deny}");
            if want.is_empty(){
                let message=result.unwrap_err().to_string();
                assert!(message.contains("C_SHARED_UNAVAILABLE"),"{message}");
                assert!(live.c_mapping.is_none());
                assert_eq!(message.contains("shm"),deny!="identity","{message}");
            }else{
                let storage=result?;
                assert_eq!(live.mapping()?.backend,want);
                assert_eq!(live.prepare_c_storage(None)?.stack,storage.stack);
                let pattern=0x0102_0304_0506_0708u64.to_ne_bytes();
                let mut out=[0u8;8];
                let cancel=Arc::new(AtomicBool::new(false));
                let window=live.c_window(cancel.clone())?;
                window.write_c(storage.stack,&pattern)?;
                live.trace.read_memory(storage.stack,&mut out)?;
                assert_eq!(out,pattern);
                live.trace.write_memory(storage.statics,&pattern)?;
                window.read_c(storage.statics,&mut out)?;
                assert_eq!(out,pattern);
                assert!(window.read_c(storage.stack-1,&mut out).is_err());
                assert!(window.write_c(storage.statics+storage.capacity as u64-1,&pattern).is_err());
                live.clear_c_storage(out.len())?;
                window.read_c(storage.statics,&mut out)?;
                assert_eq!(out,[0;8]);
                window.read_c(storage.stack,&mut out)?;
                cancel.store(true,Ordering::Release);
                assert!(window.idle());
                assert!(window.write_c(storage.stack,&[99]).is_err());
                assert!(window.read_c(storage.stack,&mut [0]).is_err());
                let fresh=live.c_window(Arc::new(AtomicBool::new(false)))?;
                fresh.read_c(storage.stack,&mut out)?;
                assert_eq!(out,pattern);
                for entry in maps()?.lines().filter(|s|s.contains("aidbg-c")){
                    assert!(entry.ends_with("(deleted)"),"{entry}");
                }
            }
            live.close()?;
            assert_eq!(maps()?,before,"{deny}");
            assert_eq!(descriptors(),count);
            check()?;
            drop(stdin);
            assert!(child.wait()?.success());
        }
        Ok(())
    }
}
