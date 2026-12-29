//! Exercise the public session worker, including observation and native
//! return handling, with a disposable child that acknowledges business work.
use aidbg_server::{Result,rpc::*,script::session::{Worker,Command}};
use serde_json::Value;
use std::{time::Duration,io::{BufReader,BufRead,Write},process::{Child,Stdio,Command as Process},
          sync::atomic::{AtomicU64,Ordering}};

fn script(src:&str,tid:Option<i32>)->CRunRequest{
    static NEXT:AtomicU64=AtomicU64::new(1);
    CRunRequest{
        request_id:format!("test-{}",NEXT.fetch_add(1,Ordering::Relaxed)),
        source:Some(c_run_request::Source::Src(src.into())),
        tid,result_wait_ms:5000,..Default::default()
    }
}
fn run(src:&str,tid:Option<i32>)->Command{Command::CRun(script(src,tid),None)}
fn armed(src:&str)->Command{Command::CRun(CRunRequest{until:"armed".into(),..script(src,None)},None)}
fn wait(id:u64)->Command{Command::ScriptWait(WaitScriptRequest{script_id:id,result_wait_ms:5000,after:None})}
async fn request(w:&Worker,c:Command)->Result<Value>{
    w.heartbeat();
    let r=tokio::time::timeout(Duration::from_secs(8),w.request(c)?.receive()).await??;
    if let Some(e)=r.error{return Err(e.into())}
    let v:Value=serde_json::from_slice(&r.result_json)?;
    if std::env::var_os("AIDBG_TEST_VERBOSE").is_some(){eprintln!("{v}")}
    Ok(v)
}
fn rc(v:&Value,n:i32){
    assert_eq!(v["phase"],"completed","{v}");
    assert_eq!(v["rc"],n,"{v}");
    assert_eq!(v["restored"],true,"{v}");
}
fn stdout(v:&Value)->String{
    v["records"].as_array().unwrap().iter().filter(|r|r["kind"]=="stdout")
        .map(|r|r["text"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn pure_c_submission_retry_and_file_identity()->Result<()>{
    let dir=tempfile::tempdir()?;
    let w=Worker::start(dir.path().into(),"c-only".into())?;
    let src="#include <stdio.h>\nint helper(int a){return a+2;} int main(void){printf(\"ok %d\\n\",7);return helper(40);}";
    let req=script(src,None);
    let first=request(&w,Command::CRun(req.clone(),None)).await?;
    rc(&first,42);
    assert_eq!(stdout(&first),"ok 7\n");
    assert_eq!(request(&w,Command::CRun(req.clone(),None)).await?,first);
    let mismatch=CRunRequest{request_id:req.request_id,..script("int main(){return 9;}",None)};
    assert_eq!(request(&w,Command::CRun(mismatch,None)).await?["accepted"],false);
    rc(&request(&w,run(src,None)).await?,42);
    let bad=request(&w,run("int main(){missing();}",None)).await?;
    assert_eq!(bad["phase"],"failed","{bad}");
    assert_eq!(bad,request(&w,wait(bad["script_id"].as_u64().unwrap())).await?);
    let file=dir.path().join("sample.c");
    std::fs::write(&file,"int main(){return 14;}")?;
    let from_file=CRunRequest{source:Some(c_run_request::Source::Server(file.display().to_string())),..script("",None)};
    let a=request(&w,Command::CRun(from_file.clone(),None)).await?;
    rc(&a,14);
    std::fs::write(&file,"int main(){return 25;}")?;
    assert_eq!(request(&w,Command::CRun(from_file,None)).await?,a);
    let now=CRunRequest{result_wait_ms:0,..script(src,None)};
    let receipt=request(&w,Command::CRun(now,None)).await?;
    assert_eq!(receipt["status"],"accepted");
    rc(&request(&w,wait(receipt["script_id"].as_u64().unwrap())).await?,42);
    w.shutdown();
    Ok(())
}

struct Fixture {
    child:Child,
    out:BufReader<std::process::ChildStdout>,
    _slot:tokio::sync::SemaphorePermit<'static>,
}
impl Fixture {
    async fn start(dir:&std::path::Path)->Result<Self>{
        Self::build(dir,"-O1").await
    }
    async fn build(dir:&std::path::Path,optimization:&str)->Result<Self>{
        use std::{os::unix::fs::PermissionsExt,sync::OnceLock};
        // These tests exercise real stop deadlines. Compile each variant
        // once and serialize live fixtures, keeping each PID and image
        // independent, including tests which modify private code pages.
        static SLOTS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(1);
        static DEBUG:OnceLock<Vec<u8>>=OnceLock::new();
        static OPTIMIZED:OnceLock<Vec<u8>>=OnceLock::new();
        let slot=SLOTS.acquire().await?;
        let cache=match optimization{"-O0"=>&DEBUG,"-O1"=>&OPTIMIZED,_=>unreachable!()};
        let bytes=cache.get_or_init(||{
            let temp=tempfile::tempdir().unwrap();
            let path=temp.path().join("meter");
            let status=Process::new("g++").args([optimization,"-g","-fno-omit-frame-pointer","-pthread","-std=c++17","../../tests/extended_c.cc","-o"])
                .arg(&path).status().expect("compile meter");
            assert!(status.success());
            std::fs::read(path).unwrap()
        });
        let exe=dir.join("meter");
        std::fs::write(&exe,bytes)?;
        std::fs::set_permissions(&exe,std::fs::Permissions::from_mode(0o700))?;
        let mut child=Process::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let out=BufReader::new(child.stdout.take().unwrap());
        let mut fixture=Fixture{child,out,_slot:slot};
        assert!(fixture.line()?.starts_with("ready "));
        Ok(fixture)
    }
    fn line(&mut self)->Result<String>{
        use std::os::fd::AsRawFd;
        if self.out.buffer().is_empty(){
            let mut fd=nix::libc::pollfd{fd:self.out.get_ref().as_raw_fd(),events:nix::libc::POLLIN,revents:0};
            let limit=std::time::Instant::now()+Duration::from_secs(4);
            loop {
                let ms=limit.saturating_duration_since(std::time::Instant::now()).as_millis();
                let n=unsafe{nix::libc::poll(&mut fd,1,ms as i32)};
                if n>0{break}
                if n==0 || ms==0{return Err("no fixture response in four seconds".into())}
                let e=std::io::Error::last_os_error();
                if e.kind()!=std::io::ErrorKind::Interrupted{return Err(e.into())}
            }
        }
        let mut line=String::new();
        if self.out.read_line(&mut line)?==0 {return Err("fixture exited".into())}
        Ok(line)
    }
    fn send(&mut self,bytes:&[u8])->Result<()>{Ok(self.child.stdin.as_mut().unwrap().write_all(bytes)?)}
    fn heartbeat(&mut self)->Result<u64>{
        self.send(b".")?;
        Ok(self.line()?.split_whitespace().nth(1).ok_or("no fixture heartbeat")?.parse()?)
    }
}
impl Drop for Fixture{
    fn drop(&mut self){
        let _=self.child.kill();
        let _=self.child.wait();
    }
}

#[tokio::test]
async fn live_c_control_and_recovery()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-live".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let read="extern unsigned target_word; int main(void){return target_word;}";
    rc(&request(&w,run(read,None)).await?,91);
    let probe=r#"#include <aidbg.h>
#include <stdio.h>
int main(void) {
    unsigned n=0;
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            printf("%u:%u\n",sequence,item->id);
            if (++n==2) break;
        }
        aidbg_breakpoint("ready") { return -1; }
        aidbg_timeout(2000ms) { break; }
    }
    return n;
}"#;
    let r=request(&w,armed(probe)).await?;
    assert_eq!(r["status"],"armed","{r}");
    let id=r["script_id"].as_u64().unwrap();
    let page=request(&w,Command::ScriptWait(WaitScriptRequest{script_id:id,result_wait_ms:0,after:Some(0)})).await?;
    assert_eq!(page["records"][0]["kind"],"armed");
    rc(&request(&w,run(read,None)).await?,91);
    let other=request(&w,armed(probe)).await?;
    assert!(other["error"].as_str().unwrap_or_default().contains("C_TARGET_BUSY"),"{other}");
    assert!(request(&w,Command::CClear).await.is_err());
    assert!(request(&w,Command::Gdb(GdbRequest{command:"p target_word".into(),interactive:false})).await.is_err());
    f.send(b"hh")?;
    let result=request(&w,wait(id)).await?;
    rc(&result,2);
    assert_eq!(stdout(&result),"0:37\n1:42\n");
    assert_eq!(result,request(&w,wait(id)).await?);
    assert_eq!(result["hits"]["delivered"],2);
    f.line()?;
    f.line()?;
    let idle=request(&w,armed(probe)).await?;
    let cancelled=request(&w,Command::ScriptCancel(idle["script_id"].as_u64().unwrap())).await?;
    assert_eq!(cancelled["phase"],"cancelled","{cancelled}");
    assert_eq!(cancelled["restored"],true);
    f.send(b"h")?;
    f.line()?;
    let timeout="#include <aidbg.h>\nint main(){aidbg_listen { aidbg_breakpoint(\"check_site\"){return 1;} aidbg_timeout(10ms) { break; } }return 7;}";
    rc(&request(&w,run(timeout,None)).await?,7);
    let pause=format!("#include <aidbg.h>\nint main(){{aidbg_pause(one({pid}),50){{return aidbg_tid()=={pid};}}return -1;}}");
    let data=request(&w,run(&pause,None)).await?;
    rc(&data,1);
    assert_eq!(data["pauses"]["new_stops"],1);
    let group=format!("#include <aidbg.h>\nint main(){{aidbg_pause(all,50){{aidbg_thread({pid}){{return aidbg_tid();}}}}return 0;}}");
    let data=request(&w,run(&group,None)).await?;
    rc(&data,pid);
    assert!(data["pauses"]["new_stops"].as_u64().unwrap()>=2);
    let out_of_bounds="int main(void){return *(volatile int *)1;}";
    assert_eq!(request(&w,run(out_of_bounds,None)).await?["phase"],"failed");
    rc(&request(&w,run(read,None)).await?,91);
    let native="unsigned add_to(unsigned *,unsigned); int main(){unsigned x=37;add_to(&x,5);return x;}";
    let data=request(&w,run(native,Some(pid))).await?;
    rc(&data,42);
    assert_eq!(data["calls"]["returned"],1);
    let job="unsigned start_async(unsigned *);unsigned wait_for_completion(void);int main(void){unsigned a=34;if(start_async(&a)&&wait_for_completion())return a;return -1;}";
    rc(&request(&w,run(job,Some(pid))).await?,42);
    let define="unsigned counter=0;";
    let value=request(&w,run(define,None)).await?;
    assert_eq!(value["definitions"][0],"counter","{value}");
    assert_eq!(request(&w,run(define,None)).await?["phase"],"failed");
    let inc="extern unsigned counter; int main(void){return ++counter;}";
    for n in 1..=2{rc(&request(&w,run(inc,Some(pid))).await?,n)}
    let cleared=request(&w,Command::CClear).await?;
    assert_eq!(cleared["removed"][0],"counter");
    assert!(f.heartbeat()?>before);
    w.shutdown();
    assert!(f.heartbeat()?>before);
    f.send(b"q")?;
    assert!(f.child.wait()?.success());
    Ok(())
}

#[tokio::test]
async fn c_metadata_queries_are_read_only_and_ready_before_arming()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-queries".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let arch=if cfg!(target_arch="aarch64"){"aarch64"}else{"i386:x86-64"};
    let query=w.request(Command::Gdb(GdbRequest{
        command:"show architecture; p check_site; p/x $; p/x &check_site; x/3i dispatch_check".into(),interactive:false
    }))?;
    let g=tokio::time::timeout(Duration::from_secs(8),query.receive()).await??;
    assert!(g.error.is_none() && g.paused_threads.is_empty(),"{:?}",g.error);
    let rows=g.session_output.iter().map(|r|serde_json::from_slice::<Value>(&r.json)).collect::<std::result::Result<Vec<_>,_>>()?;
    let lines=rows.iter().filter_map(|r|r["text"].as_str()).collect::<Vec<_>>();
    assert!(lines.len()>=5 && lines[0].contains(arch),"{lines:?}");
    assert!(lines[1].contains("void (Port *item, unsigned int sequence)") && lines[1].contains("<check_site>"),"{lines:?}");
    assert!(lines[2].starts_with("0x") && lines[1].contains(lines[2].trim()),"{lines:?}");
    assert_eq!(lines[2],lines[3]);
    assert!(lines.join("\n").contains("<dispatch_check+0x"),"{lines:?}");
    let src=r#"#include <aidbg.h>
int main(void){
    aidbg_gdb("ptype /o struct Packet; whatis check_site");
    aidbg_gdb("whatis target_word; ptype ports[0]; whatis packet.port->id; ptype *packet.port");
    aidbg_gdb("info scope check_site; show architecture");
    aidbg_gdb("info signal SIGUSR1; info signals 12");
    return aidbg_gdb("info address target_word; info functions ^check_site$; info types ^Packet$; info line check_site");
}"#;
    let r=request(&w,run(src,None)).await?;
    rc(&r,0);
    let text=stdout(&r);
    assert!(text.contains(arch),"{text}");
    assert!(text.contains("/* +1:0 | 4 */ unsigned int flags : 3;"),"{text}");
    assert!(text.contains("/* +1:3 | 4 */ unsigned int ready : 5;"),"{text}");
    assert!(text.contains("/* +13  1-byte padding */") && text.contains("/* +2  2-byte hole */"),"{text}");
    for (sig,mode) in [("SIGUSR1","forward"),("SIGUSR2","hold process")] {
        assert!(text.lines().any(|s|s.starts_with(sig) && s.ends_with(mode)),"{text}");
    }
    for expected in ["tag","id","Port * port","total size","target_word","check_site","extended_c.cc","void (Port *item, unsigned int sequence)","argument item","argument sequence","type = unsigned int","next"]{
        assert!(text.contains(expected),"expected {expected} in {text}");
    }
    assert_eq!(r["pauses"]["new_stops"],0);
    let values=r#"#include <aidbg.h>
int main(void){
    int i=1;
    return aidbg_gdb("p ports[i].id; p packet.port->id; p target_word; p conn_closed; p packet.id+i");
}"#;
    let r=request(&w,run(values,None)).await?;
    rc(&r,0);
    assert_eq!(stdout(&r),"42\n37\n91\n1\n124\n","{r}");
    assert_eq!(r["pauses"]["new_stops"],0,"{r}");
    let bad=r#"#include <aidbg.h>
int main(void){aidbg_listen { aidbg_breakpoint("check_site"){aidbg_gdb("ptype Packet; continue");break;} aidbg_timeout(500ms) { break; } }return 0;}"#;
    let r=request(&w,armed(bad)).await?;
    assert_eq!(r["phase"],"failed","{r}");
    assert!(r["error"].as_str().unwrap().contains("C_GDB"),"{r}");
    assert_eq!(r["pauses"]["install_us"],0,"{r}");
    for (cmd,hint) in [("p/x $unknown","C_REGISTER"),("x/1i $pc","aidbg_watch_info"),("info signals SIGINVALID","C_GDB"),
        ("p sequence; p item->id++","C_GDB"),("p item->no_such_field","no_such_field"),("p item; p nonexistent","nonexistent")]{
        let r=request(&w,armed(&bad.replace("ptype Packet; continue",cmd))).await?;
        assert!(r["error"].as_str().unwrap().contains(hint),"{r}");
        assert_eq!(r["pauses"]["install_us"],0,"{r}");
    }
    let good=bad.replace("ptype Packet; continue","ptype Packet");
    let r=request(&w,armed(&good)).await?;
    assert_eq!(r["status"],"armed","{r}");
    f.send(b"h")?;
    let observed=request(&w,wait(r["script_id"].as_u64().unwrap())).await?;
    rc(&observed,0);
    assert!(stdout(&observed).contains("total size"));
    f.line()?;
    let auto=r#"#include <aidbg.h>
int main(void){
    int extra=5;
    aidbg_listen(once) {
        aidbg_breakpoint("check_site") {
            aidbg_gdb("p item->id; p sequence; p item->id + extra; p *item; p/x $pc; p $sp != 0");
            { int sequence=-8; aidbg_gdb("p sequence; p target_word"); }
            aidbg_gdb("frame 1; printf \"caller=%u\\n\", caller_key; frame 0; p item->id; frame 1; p caller_key");
            aidbg_gdb("p sequence; p item->id");
            aidbg_frame(1,"dispatch_check") {
                aidbg_gdb("p caller_key; p caller_key + extra");
            }
            return 0;
        }
        aidbg_timeout(1500ms){break;}
    }
    return -1;
}"#;
    let observed=observe(&w,&mut f,auto,b"k").await?;
    rc(&observed,0);
    let text=stdout(&observed);
    assert!(text.starts_with("37\n1\n42\n{kind = 0, flags = 0, ready = 4, id = 37, next = 0x"),"{text}");
    assert!(text.contains("}\n0x") && text.ends_with("\n1\n-8\n91\ncaller=42\n37\n42\n1\n37\n42\n47\n"),"{text}");
    assert_eq!(observed["calls"]["dispatched"],0);
    let fault=bad.replace("ptype Packet; continue","p item->id; p *(unsigned *)0");
    let failed=observe(&w,&mut f,&fault,b"h").await?;
    assert_eq!(failed["phase"],"failed","{failed}");
    assert!(failed["error"].as_str().is_some_and(|e|e.contains("C_READ")),"{failed}");
    assert_eq!(failed["restored"],true,"{failed}");
    assert_eq!(failed["calls"]["dispatched"],0,"{failed}");
    let again=bad.replace("ptype Packet; continue","p item->id");
    let recovered=observe(&w,&mut f,&again,b"h").await?;
    rc(&recovered,0);
    assert_eq!(stdout(&recovered),"2\n");
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

async fn observe(w:&Worker,f:&mut Fixture,src:&str,trigger:&[u8])->Result<Value>{
    let r=request(w,armed(src)).await?;
    assert_eq!(r["status"],"armed","{src}\n{r}");
    f.send(trigger)?;
    let result=request(w,wait(r["script_id"].as_u64().unwrap())).await?;
    for _ in trigger{f.line()?;}
    Ok(result)
}

#[tokio::test]
async fn c_listen_once_arguments_and_thread_filters()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-listen".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    // The first hit finishes once without an explicit break, including
    // when the target immediately calls the same function again.
    let once=r#"int main(void){
        unsigned id=0;
        aidbg_listen(once){
            aidbg_breakpoint("check_site"){
                Port *item=aidbg_arg(0);
                id=item->id;
            }
        }
        return id;
    }"#;
    let first=observe(&w,&mut f,once,b"hh").await?;
    rc(&first,37);
    assert_eq!(first["hits"]["delivered"],1);
    if std::env::var_os("AIDBG_LISTEN_TIMEOUT_MS").is_none(){
        assert_eq!(first["records"][0]["remaining_ms"],60_000);
    }
    // Only one of five simultaneous hits needs a handler. The remaining
    // stops must be released without overflowing the delivery queue.
    let burst=observe(&w,&mut f,&once.replace("id=item->id;","id=item->id!=0;continue;"),b"H").await?;
    rc(&burst,1);
    assert_eq!(burst["hits"]["delivered"],1);
    assert_eq!(burst["hits"]["overruns"],0);
    assert_eq!(burst["hits"]["discarded"].as_u64().unwrap()+1,burst["hits"]["observed"]);

    // The main thread reaches dispatch_check, which is selected only
    // on a worker. Newly-created threads also cross check_site.
    for kind in ["hardware","software"]{
        let src=r#"#include <aidbg.h>
int main(void){
    int main_tid=PID, other=0, hits=0, passes=0;
    aidbg_foreach(thread in aidbg_threads()){
        if(thread.tid==main_tid) continue;
        other=thread.tid;
        break;
    }
    if(!other)return -1;
    const char *name="dispatch_check";
    aidbg_listen {
        aidbg_breakpoint(name, tid(other), KIND){ return -2; }
        aidbg_breakpoint("check_site", KIND, tid(other, main_tid + passes++)){
            if(aidbg_tid()!=main_tid)return -3;
            Port *p=aidbg_arg(0);
            target_local item;
            target_local sequence;
            if(item!=p || p->id!=37)return -4;
            if(sequence!=(unsigned)(uintptr_t)aidbg_arg(1))return -6;
            if(++hits==1)continue;
            break;
        }
        aidbg_timeout(2s){return -5;}
    }
    return 20*hits+passes+1;
}"#.replace("PID",&pid.to_string()).replace("KIND",kind);
        let result=observe(&w,&mut f,&src,b"Bkk").await?;
        rc(&result,42);
        assert_eq!(result["hits"]["observed"],2,"{result}");
        assert_eq!(result["records"].as_array().unwrap().iter().filter(|v|v["kind"]=="armed").count(),1);
    }
    // Five distinct code locations fit in the four x86 slots when no
    // single thread needs more than three of them.
    let split=r#"int main(){
        int me=PID, worker=0;
        aidbg_foreach(t in aidbg_threads()){ if(t.tid!=me){worker=t.tid;break;} }
        aidbg_listen(once) {
            aidbg_breakpoint("check_site",tid(me),hardware){return 42;}
            aidbg_breakpoint("ready",hardware,tid(me)){return -1;}
            aidbg_breakpoint("on_stack",tid(worker)){return -2;}
            aidbg_breakpoint("mix_fp",tid(worker)){return -3;}
            aidbg_breakpoint("dispatch_check",tid(worker)){return -4;}
            aidbg_timeout(2s){break;}
        }
        return 0;
    }"#.replace("PID",&pid.to_string());
    rc(&observe(&w,&mut f,&split,b"k").await?,42);
    let conflict=request(&w,run(&split,Some(pid))).await?;
    assert!(conflict["error"].as_str().unwrap().contains("excludes"),"{conflict}");
    assert_eq!(conflict["pauses"]["install_us"],0);
    let invalid=r#"int main(){int id=PID;
        aidbg_listen {aidbg_breakpoint("check_site",tid(id,id+0)){}}
        return 0;
    }"#.replace("PID",&pid.to_string());
    for (src,issue) in [(&invalid,"list each thread once"),(&invalid.replace("id,id+0","2147483647"),"C_THREAD_STALE")]{
        let result=request(&w,run(src,None)).await?;
        assert!(result["error"].as_str().unwrap().contains(issue),"{result}");
        assert_eq!(result["pauses"]["install_us"],0);
        assert_eq!(result["restored"],true);
    }
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_listener_deadline_rearms_without_reinstalling()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let w=Worker::start(dir.path().into(),"c-timers".into())?;
    request(&w,Command::Attach(f.child.id() as i32,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"int main(void){
        int tick=0, evaluations=0;
        uint64_t timeout=10ms;
        aidbg_listen {
            aidbg_breakpoint("check_site",software){return -1;}
            aidbg_timeout(timeout + ++evaluations * 500us){
                if(++tick==1)continue;
                if(tick==3)break;
            }
        }
        return 10*tick+evaluations;
    }"#;
    let page=request(&w,run(src,None)).await?;
    rc(&page,31);
    assert_eq!(page["hits"]["observed"],0);
    assert!(page["elapsed_ms"].as_u64().unwrap()>=30,"{page}");
    assert_eq!(page["records"].as_array().unwrap().iter().filter(|v|v["kind"]=="armed").count(),1);
    for value in [0,-1] {
        let invalid=src.replace("timeout + ++evaluations * 500us",&format!("tick + ({value})"));
        let refused=request(&w,run(&invalid,None)).await?;
        assert!(refused["error"].as_str().unwrap().contains("C_WAIT_TIMEOUT"),"{refused}");
        assert_eq!(refused["pauses"]["install_us"],0);
    }
    f.send(b"h")?;
    f.line()?;
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_thread_iteration_and_frame_queries()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-frames".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let running=r#"#include <aidbg.h>
int main(void){
    int n=0;
    aidbg_foreach(t in aidbg_threads()){ printf("%d %s\n",t.tid,t.name); ++n; }
    aidbg_gdb("info threads");
    return n;
}"#;
    let r=request(&w,run(running,None)).await?;
    rc(&r,2);
    assert!(stdout(&r).contains(&format!("TID {pid}")) && stdout(&r).contains("meter"),"{r}");
    assert_eq!(r["pauses"]["new_stops"],0);
    let group=r#"#include <aidbg.h>
int main(void){
    int n=0; aidbg_pause(all,100){
        aidbg_foreach(t in aidbg_threads()){
            aidbg_thread(t.tid) {
                if(aidbg_tid()!=t.tid || !t.stopped)return -1;
                aidbg_foreach(f in aidbg_frames(1)) { if(f.index || !f.pc || !f.sp)return -2; n++; }
            }
        }
    }
    return n;
}"#;
    rc(&request(&w,run(group,None)).await?,2);
    let first=r#"#include <aidbg.h>
int main(void){
    aidbg_pause(one(PID),100){
        aidbg_foreach(t in aidbg_threads())
            aidbg_foreach(f in aidbg_frames(1))
                return t.stopped && t.tid==PID && f.index==0 && f.pc && f.sp;
    }
    return -1;
}"#.replace("PID",&pid.to_string());
    rc(&request(&w,run(&first,None)).await?,1);
    let frame=r#"#include <aidbg.h>
int main(void){
    aidbg_listen {
        aidbg_breakpoint("meter!check_site"){
            int count=0;
            aidbg_foreach(f in aidbg_frames(4)){
                printf("frame #%u %s %s:%u\n",f.index,f.function,f.file,f.line);
                if(f.index==0 && f.pc!=aidbg_reg("pc"))return -1;
                count++;
            }
            if(count<2)return -2;
            if(aidbg_bt(2)!=2)return -5;
            if(aidbg_gdb("info registers pc sp; info args; whatis target_word; bt 2"))return -6;
            aidbg_frame(1,"dispatch_check"){
                target_local caller_key;
                aidbg_gdb("info locals");
                if(!aidbg_reg("sp"))return -3;
                return caller_key;
            }
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -4;
}"#;
    let r=observe(&w,&mut f,frame,b"k").await?;
    rc(&r,42);
    assert_eq!(stdout(&r).matches("#1 0x").count(),2,"{r}");
    for field in ["caller_key","check_site","dispatch_check","Arguments","Locals","pc","sp"]{
        assert!(stdout(&r).contains(field),"missing {field} in {r}");
    }
    let wrong=r#"#include <aidbg.h>
int main(void){aidbg_listen { aidbg_breakpoint("check_site"){target_local caller_key; return caller_key;} aidbg_timeout(1500ms) { break; } }return 1;}"#;
    let r=request(&w,armed(wrong)).await?;
    assert_eq!(r["phase"],"failed","{r}");
    let message=r["error"].as_str().unwrap();
    assert!(message.contains("info scope") && message.contains("aidbg_frame(1) { target_local caller_key; }"),"{message}");
    assert_eq!(r["pauses"]["install_us"],0);
    let mismatch=r#"#include <aidbg.h>
int main(void){aidbg_listen { aidbg_breakpoint("check_site"){aidbg_frame(1,"on_stack"){return 0;}} aidbg_timeout(1500ms) { break; } }return 1;}"#;
    let r=observe(&w,&mut f,mismatch,b"k").await?;
    assert!(r["error"].as_str().is_some_and(|v|v.contains("C_FRAME_MISMATCH")),"{r}");
    assert_eq!(r["restored"],true);
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_software_prologue_preserves_incoming_arguments()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::build(dir.path(),"-O0").await?;
    let w=Worker::start(dir.path().into(),"c-prologue".into())?;
    request(&w,Command::Attach(f.child.id() as i32,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"#include <aidbg.h>
int main(void){
    aidbg_listen {
        aidbg_breakpoint("check_site", software){
            target_local item;
            target_local sequence;
            return item->id+sequence;
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -1;
}"#;
    rc(&observe(&w,&mut f,src,b"h").await?,37);
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_watch_same_value_stores_and_read_access()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let w=Worker::start(dir.path().into(),"c-watch-access".into())?;
    request(&w,Command::Attach(f.child.id() as i32,None)).await?;
    let before=f.heartbeat()?;
    f.send(b"k")?;
    f.line()?;
    // A second dispatch_check stores 42 again. A write watchpoint must
    // still fire, regardless of the observed bytes comparing equal.
    let write=r#"#include <aidbg.h>
extern volatile unsigned completed_checks;
int main(void){
    aidbg_watchpoint(&completed_checks,4,AIDBG_WRITE,1500){
        const aidbg_watch_t *w=aidbg_watch_info();
        if(w->configured!=AIDBG_WRITE || w->access!=AIDBG_WRITE || !w->access_known)return -1;
        return w->before==42 && w->after==42;
    }
    return -2;
}"#;
    let sample=observe(&w,&mut f,write,b"k").await?;
    rc(&sample,1);
    assert_eq!(sample["hits"]["watch_pc"],if cfg!(target_arch="x86_64"){"after_access"}else{"at_access"});
    // The ordinary heartbeat response reads target_word. Read+write
    // coverage alone cannot distinguish a read from a same-value store.
    let access=r#"#include <aidbg.h>
extern unsigned target_word;
int main(void){
    aidbg_watchpoint(&target_word,sizeof target_word,AIDBG_ACCESS,1500){
        const aidbg_watch_t *w=aidbg_watch_info();
        if(w->configured!=AIDBG_ACCESS || w->access_known)return -1;
        return w->before==91 && w->after==91;
    }
    return -2;
}"#;
    rc(&observe(&w,&mut f,access,b".").await?,1);
    let read=access.replace("AIDBG_ACCESS","AIDBG_READ").replace("|| w->access_known","|| !w->access_known || w->access!=AIDBG_READ");
    if cfg!(target_arch="aarch64"){
        rc(&observe(&w,&mut f,&read,b".").await?,1);
    }else{
        let r=request(&w,armed(&read)).await?;
        assert!(r["error"].as_str().unwrap().contains("AIDBG_ACCESS"),"{r}");
        assert_eq!(r["pauses"]["install_us"],0);
    }
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[cfg(target_arch="x86_64")]
#[tokio::test]
async fn c_multiple_data_slots_share_one_stop()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let w=Worker::start(dir.path().into(),"c-watch-slots".into())?;
    request(&w,Command::Attach(f.child.id() as i32,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"#include <aidbg.h>
extern volatile unsigned completed_checks;
int main(void){
    int n=0;
    aidbg_listen {
        aidbg_watchpoint(&completed_checks,4,AIDBG_WRITE){n++;}
        aidbg_watchpoint((char*)&completed_checks+1,1,AIDBG_WRITE){return n+41;}
        aidbg_timeout(1500ms) { break; }
    }
    return -1;
}"#;
    for (source,discarded) in [(src.to_owned(),0),(src.replace("n++;","return 42;"),1)]{
        let v=observe(&w,&mut f,&source,b"h").await?;
        rc(&v,42);
        assert_eq!(v["hits"]["observed"],2,"{v}");
        assert_eq!(v["hits"]["delivered"],2-discarded,"{v}");
        assert_eq!(v["hits"]["discarded"],discarded,"{v}");
    }
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_software_filter_replays_nonselected_threads()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-software-filter".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"#include <aidbg.h>
int main(void){
    aidbg_listen { aidbg_breakpoint("check_site", software){return aidbg_tid();} aidbg_timeout(2500ms) { break; } }
    return -1;
}"#;
    let r=request(&w,Command::CRun(CRunRequest{until:"armed".into(),..script(src,Some(pid))},None)).await?;
    assert_eq!(r["status"],"armed","{r}");
    // Two unselected threads cross the same patched instruction. The
    // selected thread must still see its next hit and resume normally.
    f.send(b"Bh")?;
    let result=request(&w,wait(r["script_id"].as_u64().unwrap())).await?;
    rc(&result,pid);
    assert_eq!(result["hits"]["observed"],1);
    f.line()?;
    f.line()?;
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_mixed_software_watch_and_dynamic_locations()->Result<()> {
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-mixed".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let watch=r#"#include <aidbg.h>
extern volatile unsigned completed_checks;
int main(void){
    unsigned n=0;
    aidbg_listen {
        aidbg_breakpoint("ready"){return -1;}
        aidbg_breakpoint("meter!check_site", software){
            target_local item;
            n+=item->id;
        }
        aidbg_watchpoint(&completed_checks,sizeof completed_checks,AIDBG_WRITE){
            if(aidbg_watch_info()->address!=(uintptr_t)&completed_checks)return -2;
            if(aidbg_watch_info()->before || aidbg_watch_info()->length!=4)return -3;
            if(aidbg_watch_info()->configured!=AIDBG_WRITE || !aidbg_watch_info()->access_known
                || aidbg_watch_info()->access!=AIDBG_WRITE || !aidbg_watch_info()->pc)return -5;
            return n+aidbg_watch_info()->after;
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -4;
}"#;
    let value=observe(&w,&mut f,watch,b"h").await?;
    rc(&value,38);
    assert_eq!(value["hits"]["delivered"],2);
    let dynamic=r#"#include <aidbg.h>
int main(void){
    const char *name="check_site";
    uintptr_t pc=0;
    aidbg_listen { aidbg_breakpoint(name){ pc=aidbg_reg("pc");break; } aidbg_timeout(1500ms) { break; } }
    printf("pc=%lx\n",pc);
    aidbg_listen {
        aidbg_breakpoint(pc, software){
            if(aidbg_reg("pc")!=pc)return -1;
            aidbg_gdb("p/x $pc; print/u $sp");
            printf("%lu\n",aidbg_reg("sp"));
            return 42;
        }
        aidbg_timeout(1500ms) { break; }
    }
    return 0;
}"#;
    let r=request(&w,armed(dynamic)).await?;
    assert_eq!(r["status"],"armed","{r}");
    f.send(b"h")?;
    f.line()?;
    let id=r["script_id"].as_u64().unwrap();
    let mut round=1;
    for _ in 0..100{
        let page=request(&w,Command::ScriptWait(WaitScriptRequest{script_id:id,result_wait_ms:0,after:None})).await?;
        round=page["records"].as_array().unwrap().iter().filter(|v|v["kind"]=="armed").count();
        if round==2 || page["phase"]=="failed"{break}
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if round==2{f.send(b"h")?;}
    let r=request(&w,wait(id)).await?;
    rc(&r,42);
    let result=stdout(&r);
    let values=result.lines().collect::<Vec<_>>();
    assert_eq!(values.len(),4,"{result}");
    assert_eq!(values[0].strip_prefix("pc="),values[1].strip_prefix("0x"));
    assert_eq!(values[2],values[3]);
    f.line()?;
    let bad=r#"#include <aidbg.h>
int main(void){aidbg_listen { aidbg_breakpoint("check_site", software){return *(volatile int*)1;} aidbg_timeout(1000ms) { break; } }return -1;}"#;
    let r=observe(&w,&mut f,bad,b"h").await?;
    assert_eq!(r["phase"],"failed","{r}");
    assert_eq!(r["restored"],true,"{r}");
    f.send(b"h")?;
    f.line()?;
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_locations_and_aliases()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-locations".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    // A landing instruction such as endbr64 can precede the first statement.
    // Check the line breakpoint against DWARF and the other forms against the symbol.
    let line=include_str!("../../../tests/extended_c.cc").lines().position(|s|s.contains(r#""r"(item), "r"(sequence)"#)).unwrap()+1;
    let lookup=format!(r#"#include <aidbg.h>
int main(void){{return aidbg_gdb("info address check_site; info line extended_c.cc:{line}");}}"#);
    let r=request(&w,run(&lookup,None)).await?;
    rc(&r,0);
    let output=stdout(&r);
    let address=|prefix:&str|output.lines().find_map(|s|{
        let hex=s.strip_prefix(prefix)?.split_whitespace().next()?;
        u64::from_str_radix(hex,16).ok()
    }).unwrap_or_else(||panic!("missing {prefix} in {output}"));
    let pc=address("check_site at 0x");
    let line_pc=address(&format!("extended_c.cc:{line} at 0x"));
    let maps=std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let row=maps.lines().find(|s|s.ends_with("/meter")).unwrap();
    let base=u64::from_str_radix(row.split_once('-').unwrap().0,16)?;
    // Check rejections before deliberately consuming the stop budget.
    for (body,expected) in [
        (r#"aidbg_listen { aidbg_breakpoint("check_site"){} aidbg_breakpoint("meter!check_site", software){} aidbg_timeout(500ms) { break; } }"#.into(),"C_SITE_ALIAS"),
        (format!(r#"aidbg_listen {{ aidbg_breakpoint("check_site"){{}} aidbg_breakpoint(0x{pc:x}UL){{}} aidbg_timeout(500ms) {{ break; }} }}"#),"C_SITE_ALIAS"),
        ("aidbg_listen { aidbg_breakpoint(0x10000){} aidbg_timeout(500ms) { break; } }".into(),"outside the target"),
        ("aidbg_watchpoint(1,4,AIDBG_WRITE,500){}".into(),"C_WATCH"),
        ("int local=1; aidbg_watchpoint(&local,4,AIDBG_WRITE,500){}".into(),"C_LOCATION_INVALID"),
        (r#"aidbg_listen { target_signal(10){}target_signal(10){} aidbg_timeout(500ms) { break; } }"#.into(),"C_SIGNAL"),
        ("aidbg_listen { aidbg_catch_syscall(1,AIDBG_ENTRY){}aidbg_catch_syscall(1,AIDBG_BOTH){} aidbg_timeout(500ms) { break; } }".into(),"C_SYSCALL"),
    ]{
        let src=format!("#include <aidbg.h>\nint main(void){{{body}return 0;}}");
        let r=request(&w,armed(&src)).await?;
        assert_eq!(r["phase"],"failed","{src}\n{r}");
        assert!(r["error"].as_str().unwrap().contains(expected),"{expected} {src}\n{r}");
        assert_eq!(r["restored"],true,"{r}");
    }
    for (loc,expected) in [
        (format!("\"extended_c.cc:{line}\""),line_pc),
        (format!("\"meter+0x{:x}\"",pc-base),pc),
        (format!("0x{pc:x}UL"),pc),
        (format!("\"*0x{pc:x}\""),pc),
    ]{
        let code=format!(r#"#include <aidbg.h>
int main(void){{aidbg_listen {{ aidbg_breakpoint({loc}){{return aidbg_reg("pc")==0x{expected:x}UL;}} aidbg_timeout(1500ms) {{ break; }} }}return -1;}}"#);
        rc(&observe(&w,&mut f,&code,b"h").await?,1);
    }
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_software_install_rollback_cancellation_timeout_and_rearm()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-software-rollback".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    #[cfg(target_arch="x86_64")]
    {
        let slots=r#"#include <aidbg.h>
int main(void){aidbg_listen {
    aidbg_breakpoint("check_site", software){}
    aidbg_breakpoint("on_stack",hardware){} aidbg_breakpoint("mix_fp",hardware){}
    aidbg_breakpoint("on_signal"){} aidbg_breakpoint("ready"){}
    aidbg_breakpoint("dispatch_check"){}
    aidbg_timeout(500ms) { break; }
}return 0;}"#;
        let r=request(&w,armed(slots)).await?;
        assert!(r["error"].as_str().unwrap().contains("C_SLOTS"),"{r}");
        assert_eq!(r["restored"],true);
    }
    let soft=r#"#include <aidbg.h>
int main(void){aidbg_listen { aidbg_breakpoint("check_site", software){return 42;} aidbg_timeout(1200ms) { break; } }return 0;}"#;
    let r=request(&w,armed(soft)).await?;
    assert_eq!(r["status"],"armed","{r}");
    let cancel=request(&w,Command::ScriptCancel(r["script_id"].as_u64().unwrap())).await?;
    assert_eq!(cancel["restored"],true,"{cancel}");
    rc(&request(&w,run(&soft.replace("1200","20"),None)).await?,0);
    rc(&observe(&w,&mut f,soft,b"h").await?,42);
    w.shutdown();
    f.send(b"h")?;
    f.line()?;
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_sleep_is_cancellable_without_a_target()->Result<()>{
    let dir=tempfile::tempdir()?;
    let w=Worker::start(dir.path().into(),"sleep".into())?;
    let src="#include <aidbg.h>\nint main(){uint64_t start=aidbg_monotonic_ms();aidbg_sleep_ms(15);return aidbg_monotonic_ms()-start>=15;}";
    rc(&request(&w,run(src,None)).await?,1);
    let req=script(&src.replace("ms(15)","ms(5000)"),None);
    let r=request(&w,Command::CRun(CRunRequest{result_wait_ms:30,..req},None)).await?;
    let cancelled=request(&w,Command::ScriptCancel(r["script_id"].as_u64().unwrap())).await?;
    assert_eq!(cancelled["phase"],"cancelled","{cancelled}");
    assert_eq!(cancelled["restored"],true);
    w.shutdown();
    Ok(())
}

#[tokio::test]
async fn c_return_entry_recursion_and_timeout()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-return".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let reg=if cfg!(target_arch="x86_64"){"eax"}else{"w0"};
    let one=r#"#include <aidbg.h>
int main(void){
    aidbg_return("dispatch_check",1500){return aidbg_reg("RET_REG");}
    return -1;
}"#.replace("RET_REG",reg);
    let value=observe(&w,&mut f,&one,b"k").await?;
    rc(&value,42);
    assert_eq!(value["hits"]["return_entries"],1);
    assert_eq!(value["hits"]["returns"],1);
    assert!(value["hits"]["return_internal_us"].as_u64().unwrap()>0);
    assert_eq!(value["hits"]["delivered"],1);
    let recurse=r#"#include <aidbg.h>
int main(void){
    int entered=0,returned=0;
    aidbg_listen {
        aidbg_breakpoint("recursive_check"){entered++;}
        aidbg_return("recursive_check"){
            if(entered!=4 || aidbg_reg("RET_REG")!=39+returned)return -2;
            if(++returned==4)return 42;
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -1;
}"#.replace("RET_REG",reg);
    let value=observe(&w,&mut f,&recurse,b"r").await?;
    rc(&value,42);
    assert_eq!(value["hits"]["delivered"],8);
    assert_eq!(value["hits"]["returns"],4);
    assert_eq!(value["hits"]["unreturned"],0);
    let slow=r#"#include <aidbg.h>
int main(void){
    aidbg_return("delayed_check",100){return -1;}
    return 42;
}"#;
    let value=observe(&w,&mut f,slow,b"d").await?;
    rc(&value,42);
    assert_eq!(value["hits"]["return_entries"],1,"{value}");
    assert_eq!(value["hits"]["unreturned"],1,"{value}");
    assert_eq!(value["hits"]["delivered"],0,"{value}");
    rc(&observe(&w,&mut f,&one,b"k").await?,42);
    assert!(f.heartbeat()?>before);
    w.shutdown();
    Ok(())
}

#[tokio::test]
async fn c_filtered_syscall_limit_stops_tracing_and_releases_target()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"c-filter-budget".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"#include <aidbg.h>
#include <sys/syscall.h>
int main(void){
    aidbg_catch_syscall(SYS_openat,AIDBG_EXIT,4000){return -1;}
    return 0;
}"#;
    let r=request(&w,Command::CRun(CRunRequest{until:"armed".into(),..script(src,Some(pid))},None)).await?;
    assert_eq!(r["status"],"armed","{r}");
    // read, gettid and write each stop twice. No openat is expected.
    let bytes=[b'y';760];
    f.send(&bytes)?;
    for _ in bytes{f.line()?;}
    let result=request(&w,wait(r["script_id"].as_u64().unwrap())).await?;
    assert_eq!(result["phase"],"failed","{result}");
    assert!(result["error"].as_str().unwrap().contains("C_LIMIT"),"{result}");
    assert_eq!(result["restored"],true,"{result}");
    assert_eq!(result["hits"]["observed"],0,"{result}");
    assert!(result["hits"]["filtered_us"].as_u64().unwrap()>0,"{result}");
    assert!((1..=4096).contains(&result["hits"]["syscall_stops"].as_u64().unwrap()));
    assert!(f.heartbeat()?>before);
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_signal_delivery_and_paired_syscalls()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"events".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let signal=r#"#include <aidbg.h>
int main(void){
    target_signal(SIGUSR1,1200) {
        const aidbg_siginfo_t *s=aidbg_siginfo();
        if(s->si_signo!=SIGUSR1 || !s->has_sender || s->si_pid!=aidbg_tid()
           || s->has_addr || s->retained)return -1;
        return 42;
    }
    return -2;
}"#;
    rc(&observe(&w,&mut f,signal,b"u").await?,42);
    let flag="extern volatile int handled; int main(void){return handled;}";
    rc(&request(&w,run(flag,None)).await?,1);
    let wide=request(&w,run(&flag.replace("int handled","long handled"),None)).await?;
    assert!(wide["error"].as_str().unwrap().contains("symbol size"),"{wide}");
    let hidden=request(&w,run("int handled;",Some(pid))).await?;
    assert!(hidden["error"].as_str().unwrap().contains("C_GLOBAL_EXISTS"),"{hidden}");
    let read="extern volatile unsigned completed_checks; int main(){return completed_checks;}";
    rc(&request(&w,run(read,None)).await?,1);
    let fail=signal.replace("return 42;","return *(volatile int *)1;");
    let r=observe(&w,&mut f,&fail,b"u").await?;
    assert_eq!(r["phase"],"failed","{r}");
    assert_eq!(r["restored"],true,"{r}");
    rc(&request(&w,run(read,None)).await?,1);
    let syscalls=r#"#include <aidbg.h>
#include <sys/syscall.h>
#include <signal.h>
int main(void){
    int thread=0;
    aidbg_listen {
        target_signal(SIGUSR1){return -5;}
        aidbg_catch_syscall(SYS_gettid,AIDBG_ENTRY){
            if(aidbg_syscall_info()->phase!=AIDBG_ENTRY)return -1;
            thread=aidbg_tid();
        }
        aidbg_catch_syscall(SYS_gettid,AIDBG_EXIT){
            const aidbg_syscall_t *s=aidbg_syscall_info();
            printf("%s %ld %ld\n",s->name,s->number,s->result);
            if(s->phase!=AIDBG_EXIT || s->number!=SYS_gettid || s->failed)return -2;
            return s->result==thread && thread==aidbg_tid()?42:-3;
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -4;
}"#;
    let r=observe(&w,&mut f,syscalls,b"y").await?;
    rc(&r,42);
    assert_eq!(r["hits"]["delivered"],2,"{r}");
    assert!(r["hits"]["syscall_stops"].as_u64().unwrap()>=2 && stdout(&r).contains("gettid"),"{r}");
    rc(&request(&w,run(read,None)).await?,pid);
    let both=r#"#include <aidbg.h>
#include <sys/syscall.h>
int main(){
    int n=0;
    aidbg_catch_syscall(SYS_gettid,AIDBG_BOTH,1500){
        if(aidbg_syscall_info()->phase==AIDBG_ENTRY){n++;continue;}
        return n;
    }
    return -1;
}"#;
    let r=request(&w,Command::CRun(CRunRequest{until:"armed".into(),..script(both,Some(pid))},None)).await?;
    assert_eq!(r["status"],"armed","{r}");
    f.send(b"y")?;
    rc(&request(&w,wait(r["script_id"].as_u64().unwrap())).await?,1);
    f.line()?;
    let r=request(&w,armed(syscalls)).await?;
    let result=request(&w,Command::ScriptCancel(r["script_id"].as_u64().unwrap())).await?;
    assert_eq!(result["restored"],true,"{result}");
    assert!(f.heartbeat()?>before);
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}

#[tokio::test]
async fn c_signal_preserves_retained_fault_and_stop_identity()->Result<()>{
    let dir=tempfile::tempdir()?;
    let mut f=Fixture::start(dir.path()).await?;
    let pid=f.child.id() as i32;
    let w=Worker::start(dir.path().into(),"retained".into())?;
    request(&w,Command::Attach(pid,None)).await?;
    let before=f.heartbeat()?;
    let src=r#"#include <aidbg.h>
#include <signal.h>
int main(){int n=0; target_signal(SIGUSR2,1500){n=aidbg_siginfo()->si_signo;} return n;}"#;
    let armed=request(&w,armed(src)).await?;
    f.send(b"U")?;
    let r=request(&w,wait(armed["script_id"].as_u64().unwrap())).await?;
    rc(&r,nix::libc::SIGUSR2);
    assert_eq!(r["hits"]["retained_signals"],1,"{r}");
    let status=request(&w,Command::Status).await?;
    assert!(status.as_str().unwrap().contains("SIGUSR2 (sequence 1)"),"{status}");
    // The C result must leave the retained signal and its diagnostic intact.
    // The next debugger reply receives the summary once for that same stop.
    for expected in [1,0] {
        let query=w.request(Command::Gdb(GdbRequest{command:"info signals SIGUSR2".into(),interactive:false}))?;
        let reply=tokio::time::timeout(Duration::from_secs(8),query.receive()).await??;
        assert!(reply.error.is_none() && reply.paused_threads.contains(&pid),"{:?}",reply.error);
        let rows=reply.session_output.iter().map(|r|serde_json::from_slice::<Value>(&r.json))
            .collect::<std::result::Result<Vec<_>,_>>()?;
        let summaries=rows.iter().filter(|r|r["kind"]=="stop_summary").collect::<Vec<_>>();
        assert_eq!(summaries.len(),expected,"{rows:?}");
        for row in summaries {
            assert_eq!(row["sequence"],1);
            assert_eq!(row["tid"],pid);
            assert!(row["text"].as_str().unwrap().contains("SIGUSR2"),"{row}");
        }
    }
    let discard=|sequence|Command::DecideSignal(SignalRequest{tid:pid,sequence,action:signal_request::Action::DiscardResume.into()});
    assert!(request(&w,discard(99)).await.is_err());
    request(&w,discard(1)).await?;
    assert!(request(&w,discard(1)).await.is_err());
    f.line()?;
    w.shutdown();
    assert!(f.heartbeat()?>before);
    Ok(())
}
