mod shared;
mod session;
mod storage;

use aidbg_engine::script::session::target::Live;
use aro_pipeline::{Callee,Compiler,Counts,Program,Result,Target,Types};
use session::{Session,Ticket};
use shared::Mapping;
use storage::Symbols;
use std::{io::{BufRead,BufReader,Read,Write},os::fd::AsRawFd,path::Path,
    process::{Child,ChildStdout,Command,Stdio},sync::{Arc,mpsc::RecvTimeoutError},
    time::{Instant,Duration}};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _=self.0.wait();
    }
}

struct Pipe {
    proc:ChildGuard,
    output:BufReader<ChildStdout>,
}

impl Pipe {
    fn start(path:&Path)->Result<(Self,Target,u64,Symbols)> {
        let mut proc=ChildGuard(Command::new(path).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?);
        let mut output=BufReader::new(proc.0.stdout.take().unwrap());
        let mut line=String::new();
        output.read_line(&mut line)?;
        let mut parts=line.split_ascii_whitespace();
        let hex=|s:&str|u64::from_str_radix(s.trim_start_matches("0x"),16);
        let base=hex(parts.next().ok_or("ports address")?)?;
        let size=parts.next().ok_or("array size")?.parse()?;
        let sum=parts.next().ok_or("oracle")?.parse()?;
        let mut address=|| -> Result<u64> {Ok(hex(parts.next().ok_or("fixture address")?)?)};
        let symbols=Symbols{
            functions:[address()?,address()?,address()?],
            module:path.file_name().unwrap().to_string_lossy().into_owned(),
            base:address()?,word:address()?,
        };
        let pid=proc.0.id().try_into()?;
        Ok((Self{proc,output},Target{pid,base,size},sum,symbols))
    }
    fn send(&mut self,b:u8)->Result<()> {
        self.proc.0.stdin.as_mut().unwrap().write_all(&[b])?;
        Ok(())
    }
    fn event(&mut self,expected:u8,ms:i32)->Result<bool> {
        let mut p=libc::pollfd{fd:self.output.get_ref().as_raw_fd(),events:libc::POLLIN,revents:0};
        let n=unsafe{libc::poll(&mut p,1,ms)};
        if n<0 {return Err(std::io::Error::last_os_error().into());}
        if n==0 {return Ok(false);}
        let mut b=[0u8];
        self.output.read_exact(&mut b)?;
        if b[0]!=expected {return Err("bad event from fixture".into());}
        Ok(true)
    }
    fn ping(&mut self)->Result<()> {
        self.send(b'?')?;
        if !self.event(b'P',1500)? {return Err("fixture not progressing".into());}
        Ok(())
    }

    fn enter(&mut self,s:&mut Session,offset:u64,expected:u32)->Result<()> {
        let deadline=Instant::now()+Duration::from_secs(3);
        loop {
            s.tick()?;
            if self.event(b'E',1)? {break;}
            if Instant::now()>deadline {return Err("target did not enter adjust".into());}
        }
        assert_eq!(s.offset(),offset);
        s.at_gate(expected)?;
        std::thread::sleep(Duration::from_millis(12));
        Ok(())
    }

    fn release(&mut self,s:&mut Session)->Result<()> {
        let before=s.returns;
        self.send(b'+')?;
        let deadline=Instant::now()+Duration::from_secs(3);
        while s.returns==before {
            s.tick()?;
            if Instant::now()>deadline {return Err("target did not finish adjust".into());}
            std::thread::sleep(Duration::from_micros(100));
        }
        Ok(())
    }

}

fn no_leaks(pid:i32)->Result<()> {
    for p in [pid,std::process::id() as i32] {
        let root=format!("/proc/{p}");
        let matches=|s:&str|s.contains("memfd:aidbg-call") || s.contains("/dev/shm/aidbg-call-");
        assert!(!matches(&std::fs::read_to_string(format!("{root}/maps"))?));
        for fd in std::fs::read_dir(format!("{root}/fd"))? {
            if let Ok(path)=std::fs::read_link(fd?.path()) {assert!(!matches(&path.to_string_lossy()));}
        }
    }
    Ok(())
}

fn ordinary(ticket:Ticket,expected:u64)->Result<()> {
    assert_eq!(ticket.take()?,(expected,Counts::default()));
    Ok(())
}

fn main()->Result<()> {
    let path=std::env::args().nth(1).ok_or("expected fixture path")?;
    let path=Path::new(&path);
    let expected=std::env::args().nth(2).unwrap_or_else(||"auto".into());
    let dump=std::env::var_os("ARO_DUMP").is_some();
    aidbg_engine::wait::start_server_notifications()?;
    let mut compiler=Compiler::new(Types::from_fixture(path)?);
    let local=Arc::new(compiler.compile(include_str!("../local.c"),dump)?.0);
    let two=Arc::new(compiler.compile(include_str!("../two.c"),dump)?.0);
    let scan=Arc::new(compiler.compile(include_str!("../scan.c"),dump)?.0);
    let worker=Arc::new(compiler.compile(include_str!("../async.c"),dump)?.0);
    let scopes=Arc::new(compiler.compile(include_str!("../scopes.c"),dump)?.0);
    let globals=Arc::new(compiler.compile(include_str!("../globals.c"),dump)?.0);
    let external=Arc::new(compiler.compile(include_str!("../extern.c"),dump)?.0);
    let (mut pipe,array,sum,symbols)=Pipe::start(path)?;
    let location=format!("{}+{:#x}",symbols.module,symbols.word-symbols.base);
    let mut compile=|src:&str|->Result<Arc<Program>>{Ok(Arc::new(compiler.compile(src,dump)?.0))};
    let located=compile(&format!("extern unsigned counter@{location}; unsigned f(void) {{return counter;}}"))?;
    let wrong=compile("extern unsigned counter@missing.so+0x0; unsigned f(void) {return counter;}")?;
    let named=compile("extern unsigned target_word; unsigned f(void) {return target_word;}")?;
    let collide=compile("unsigned target_word = 4; unsigned f(void) {return target_word;}")?;
    let duplicate=compile("unsigned unused; unsigned counter=88; unsigned f(void) {return counter;}")?;
    let private=compile("extern unsigned seed; unsigned f(void) {return seed;}")?;
    let rename=compile("unsigned other = 41; unsigned f(void) {static unsigned visits; ++visits; return other + visits;}")?;
    let reset=compile("unsigned counter = 9; unsigned f(void) {return counter;}")?;
    let mixed=compile(include_str!("../mixed.c"))?;
    let incompatible=compile("extern int counter; unsigned f(void) {return counter;}")?;
    let duplicate_static=compile("static unsigned seed; unsigned f(void) {return seed;}")?;
    let signed=compile("int balance = -3; unsigned f(void) {return balance + 6;}")?;
    let signed_extern=compile("extern int balance; unsigned f(void) {balance += 7; return balance;}")?;
    let pid=array.pid;
    let mut live=Live::attach(pid)?;
    live.prepare_scratch(Some(pid))?;
    live.resume_initial()?;
    let mapping=Mapping::create(&mut live)?;
    let Some(mapping)=mapping else {
        live.close()?;
        pipe.ping()?;
        no_leaks(pid)?;
        if expected!="none" {return Err("shared memory unavailable, refusing call".into());}
        println!("no shared backend: refused before dispatch, clean detach, fixture alive");
        return Ok(());
    };
    if expected!="auto" {assert_eq!(mapping.backend,expected);}
    let mut s=Session::new(live,array,symbols,mapping);

    std::io::stderr().write_all(b"ARO_FRAME_ON\n")?;
    let request=s.submit(local.clone())?;
    pipe.enter(&mut s,0,42)?;
    assert_eq!(request.wait(Duration::from_millis(2)),Err(RecvTimeoutError::Timeout));
    pipe.release(&mut s)?;
    ordinary(request,52)?;
    println!("local: initialized 37, observed 42 BEFORE native return, resumed 45 + 7 = 52");

    let dropped=s.submit(local.clone())?;
    pipe.enter(&mut s,0,42)?;
    let timed_out=std::thread::spawn(move || {
        assert_eq!(dropped.wait(Duration::from_millis(5)),Err(RecvTimeoutError::Timeout));
    });
    timed_out.join().unwrap();
    assert!(s.submit(local.clone()).is_err());
    assert!(s.close().is_err());
    s.at_gate(42)?;
    pipe.release(&mut s)?;
    assert_eq!((s.pending(),s.dispatches,s.returns,s.abandoned),(false,2,2,1));
    println!("waiter timeout + drop: frame held until C return, result discarded");

    let both=s.submit(two.clone())?;
    pipe.enter(&mut s,0,55)?;
    pipe.release(&mut s)?;
    pipe.enter(&mut s,4,95)?;
    pipe.release(&mut s)?;
    ordinary(both,170)?;
    println!("two locals: offsets 0 and 4, resumed twice, sum 170");

    let previous=s.returns as u64;
    let first_id=37+previous;
    std::io::stderr().write_all(b"ARO_SCAN_ON\n")?;
    let last=s.submit(scan)?;
    pipe.enter(&mut s,0,(sum+previous+5) as u32)?;
    pipe.release(&mut s)?;
    let (v,counts)=last.take()?;
    assert_eq!(v,sum+previous+8+7+first_id+1);
    assert_eq!(counts,Counts{logical:573,calls:2,bytes:2*343*16});
    println!("scan: result {v}, reads before and after adjust: {counts:?}");
    assert_eq!((s.dispatches,s.returns,s.abandoned),(5,5,1));

    std::io::stderr().write_all(b"ARO_ASYNC_ON\n")?;
    let late=s.submit(worker.clone())?;
    assert_eq!((s.callee(),s.stack_used()),(Some(Callee::Start),4));
    let deadline=Instant::now()+Duration::from_secs(3);
    while s.callee()==Some(Callee::Start) {
        s.tick()?;
        if Instant::now()>deadline {return Err("start_async did not return".into());}
    }
    assert_eq!((s.callee(),s.stack_used()),(Some(Callee::Wait),4));
    assert!(s.submit(local.clone()).is_err());
    assert!(s.close().is_err());
    s.drain()?;
    ordinary(late,45)?;
    assert_eq!(s.stack_used(),0);
    pipe.ping()?;
    println!("script: start_async(&value), wait_for_completion(), read 45, stack 4 -> 0");

    let abandoned=s.submit(worker)?;
    drop(abandoned);
    s.drain()?;
    assert_eq!((s.stack_used(),s.dispatches,s.returns,s.abandoned),(0,9,9,2));
    println!("dropped receiver: C script completed both start and wait before popping frame");

    std::io::stderr().write_all(b"ARO_SCOPE_ON\n")?;
    assert_eq!(scopes.words,2);
    let nested=s.submit(scopes)?;
    for (offset,expected) in [(0,35),(4,15),(4,25)] {
        assert_eq!(s.stack_used(),8);
        pipe.enter(&mut s,offset,expected)?;
        pipe.release(&mut s)?;
    }
    ordinary(nested,84)?;
    assert_eq!(s.stack_used(),0);
    println!("scopes: offsets 0, 4, 4, peak 8 bytes, result 84");

    std::io::stderr().write_all(b"ARO_GLOBAL_ON\n")?;
    let page=s.page() as u64;
    for (at_gate,expected) in [(15,25),(23,35)] {
        let t=s.submit(globals.clone())?;
        pipe.enter(&mut s,page,at_gate)?;
        assert_eq!(s.stack_used(),0);
        assert!(s.clear_globals().is_err());
        pipe.release(&mut s)?;
        ordinary(t,expected)?;
    }
    drop(globals);
    assert_eq!(s.static_count(),4);
    ordinary(s.submit(external.clone())?,27)?;
    let reject=|s:&mut Session,p:Arc<Program>,expected:&str|->Result<()> {
        let before=(s.static_count(),s.dispatches);
        let err=s.submit(p).err().ok_or("expected a binding error")?.to_string();
        assert!(err.contains(expected),"{err}");
        assert_eq!((s.static_count(),s.dispatches),before);
        assert_eq!(s.stack_used(),0);
        println!("expected rejection: {err}");
        Ok(())
    };
    reject(&mut s,duplicate,"duplicate global 'counter'")?;
    reject(&mut s,duplicate_static,"duplicate global 'seed'")?;
    reject(&mut s,incompatible,"incompatible extern counter")?;
    reject(&mut s,collide,"duplicate global 'target_word'")?;
    reject(&mut s,private,"unresolved extern seed")?;
    reject(&mut s,wrong,"unresolved fixture location")?;
    ordinary(s.submit(rename.clone())?,42)?;
    ordinary(s.submit(rename)?,43)?;
    assert_eq!(s.static_count(),6);
    for p in [named,located] {
        assert_eq!(s.submit(p)?.take()?,(91,Counts{logical:1,calls:1,bytes:4}));
    }
    ordinary(s.submit(external.clone())?,28)?;
    println!("static: 25 -> 35, extern counter 27 -> 28, target_word and @{location} both 91");
    let combined=s.submit(mixed)?;
    assert_eq!(s.stack_used(),4);
    s.drain()?;
    ordinary(combined,36)?;
    ordinary(s.submit(external.clone())?,37)?;
    ordinary(s.submit(signed)?,3)?;
    ordinary(s.submit(signed_extern)?,4)?;
    println!("mixed: extern 28 -> stack -> worker 36 -> extern 37, signed balance -3 -> 4");
    assert_eq!(s.clear_globals()?,7);
    assert_eq!(s.clear_globals()?,0);
    reject(&mut s,external.clone(),"unresolved extern counter")?;
    ordinary(s.submit(reset)?,9)?;
    ordinary(s.submit(external)?,10)?;
    assert_eq!(s.clear_globals()?,1);
    println!("clear_globals: 7 cleared, stale extern rejected, redefinition 9 -> 10");

    std::io::stderr().write_all(b"ARO_DRAIN_ON\n")?;
    let waiting=s.submit(local)?;
    pipe.enter(&mut s,0,42)?;
    std::thread::scope(|scope| -> Result<()> {
        let gate=pipe.proc.0.stdin.as_mut().unwrap();
        let release=scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            gate.write_all(b"+")
        });
        s.drain()?;
        release.join().unwrap()?;
        Ok(())
    })?;
    ordinary(waiting,52)?;
    assert_eq!((s.dispatches,s.returns,s.abandoned,s.stack_used()),(17,17,2,0));
    std::io::stderr().write_all(b"ARO_FRAME_OFF\n")?;
    s.close()?;
    pipe.ping()?;
    no_leaks(pid)?;
    println!("shutdown drained; 17 native returns, stack empty, mappings and fds closed, fixture alive");
    Ok(())
}
