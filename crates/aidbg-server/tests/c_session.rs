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
}
impl Fixture {
    fn start(dir:&std::path::Path)->Result<Self>{
        let exe=dir.join("meter");
        let status=Process::new("g++").args(["-O1","-g","-fno-omit-frame-pointer","-pthread","-std=c++17","../../tests/extended_c.cc","-o"])
            .arg(&exe).status()?;
        assert!(status.success());
        let mut child=Process::new(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let out=BufReader::new(child.stdout.take().unwrap());
        let mut fixture=Fixture{child,out};
        assert!(fixture.line()?.starts_with("ready "));
        Ok(fixture)
    }
    fn line(&mut self)->Result<String>{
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
    let mut f=Fixture::start(dir.path())?;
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
    while (aidbg_wait(2000)) {
        if (aidbg_hit("check_site")) {
            target_local item;
            target_local sequence;
            printf("%u:%u\n",sequence,item->id);
            if (++n==2) break;
        } else if (aidbg_hit("ready")) return -1;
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
    let timeout="#include <aidbg.h>\nint main(){if(aidbg_wait(10)){if(aidbg_hit(\"check_site\"))return 1;}return 7;}";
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
