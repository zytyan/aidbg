//! Stdio tap and asynchronous local JSONL writer. Never write logs to MCP stdout.
use super::*;
use std::{io::{self,Write},pin::Pin,sync::{mpsc,atomic::{AtomicU64,AtomicUsize,Ordering::Relaxed}},
    task::{Context,Poll},time::{Instant,SystemTime,UNIX_EPOCH}};
use tokio::io::{AsyncRead,AsyncWrite,ReadBuf};

const LIMIT:usize=32*1024*1024;
enum Item {
    Wire(&'static str,Vec<u8>),
    Data(&'static str,Value),
    Reply(u64,Box<ToolReply>),
    Engine(u64,u64,AuditBatch),
    End,
}
struct Entry { us:u64, size:usize, lost_before:u64, item:Item }
#[derive(Clone)]
pub struct Audit(Arc<Inner>);
struct Inner {
    tx:mpsc::SyncSender<Entry>, start:Instant, bytes:AtomicUsize, lost:AtomicU64, next:AtomicU64,
    secrets:std::sync::Mutex<Vec<String>>,
}

impl Audit {
    pub fn open(path:PathBuf) -> Result<(Self,std::thread::JoinHandle<io::Result<()>>)> {
        let mut opts=std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file=opts.open(path)?;
        let (tx,rx)=mpsc::sync_channel(512);
        let log=Self(Arc::new(Inner{tx,start:Instant::now(),bytes:0.into(),lost:0.into(),next:1.into(),secrets:Default::default()}));
        let sink=log.clone();
        let writer=std::thread::Builder::new().name("aidbg-audit".into()).spawn(move|| {
            let result=sink.write(rx,io::BufWriter::with_capacity(65536,file));
            if let Err(e)=&result {eprintln!("Audit stopped writing: {e}");}
            result
        })?;
        log.data("start",json!({"format":1,"client":aidbg::BUILD_VERSION,"unix_us":SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros() as u64}));
        Ok((log,writer))
    }
    fn send(&self,size:usize,build:impl FnOnce()->Item) {
        let size=size.max(128);
        if self.0.bytes.try_update(Relaxed,Relaxed,|n|n.checked_add(size).filter(|v|*v<=LIMIT)).is_ok() {
            // Deliver the gap after the queued backlog, before the next accepted item.
            let entry=Entry{us:self.us(),size,item:build(),lost_before:self.0.lost.swap(0,Relaxed)};
            let lost=entry.lost_before;
            if self.0.tx.try_send(entry).is_ok() {return}
            self.0.lost.fetch_add(lost,Relaxed);
            self.0.bytes.fetch_sub(size,Relaxed);
        }
        self.0.lost.fetch_add(1,Relaxed);
    }
    fn us(&self)->u64 {self.0.start.elapsed().as_micros() as u64}
    pub fn next(&self)->u64 {self.0.next.fetch_add(1,Relaxed)}
    pub fn secret(&self,text:&str) {
        let mut keys=self.0.secrets.lock().unwrap();
        if text.len()<16 {return}
        let escaped=serde_json::to_string(text).unwrap();
        let key=&escaped[1..escaped.len()-1];
        if !keys.iter().any(|s|s==key) {keys.push(key.to_owned());}
    }
    pub fn data(&self,kind:&'static str,data:Value) {
        self.send(estimated(&data),||Item::Data(kind,data));
    }
    pub fn reply(&self,call:u64,wire:&ToolReply) {
        use aidbg_protocol::rpc::message_size;
        self.send(message_size(wire),||Item::Reply(call,Box::new(wire.clone())));
    }
    pub fn close(&self) {
        let _=self.0.tx.send(Entry{us:self.us(),size:0,lost_before:self.0.lost.swap(0,Relaxed),item:Item::End});
    }
    fn write(&self,rx:mpsc::Receiver<Entry>,mut out:impl Write)->io::Result<()> {
        let mut index=0u64;
        while let Ok(Entry{us,size,item,lost_before})=rx.recv() {
            self.0.bytes.fetch_sub(size,Relaxed);
            let secrets=self.0.secrets.lock().unwrap().clone();
            let mut emit=|kind:&str,mut data:Value|->io::Result<()> {
                // Tool definitions contain schema properties named "endpoint" and "session".
                if kind!="mcp_out" || !data.pointer("/result/tools").is_some_and(Value::is_array) {
                    redact(&mut data);
                }
                index+=1;
                #[derive(serde::Serialize)]
                struct Record<'a>{n:u64,us:u64,kind:&'a str,data:Value}
                let mut line=serde_json::to_string(&Record{n:index,us,kind,data})?;
                for key in &secrets {
                    if key.len()>=16 && line.contains(key) {line=line.replace(key,"[redacted]");}
                }
                writeln!(out,"{line}")
            };
            if lost_before!=0 {emit("gap",json!({"queue":"client","dropped_items":lost_before}))?;}
            match item {
                Item::Wire(kind,bytes)=>match serde_json::from_slice::<Value>(&bytes) {
                    Ok(v)=>emit(kind,v)?,
                    Err(_)=>emit("gap",json!({"invalid_json":kind,"bytes":bytes.len()}))?,
                },
                Item::Data(k,d)=>emit(k,d)?,
                Item::Reply(call,wire)=>match aidbg_protocol::reply::SessionReply::decode(*wire) {
                    Ok(reply)=>emit("raw_reply",json!({"call":call,"reply":reply}))?,
                    Err(_)=>emit("gap",json!({"call":call,"error":"invalid server reply"}))?,
                },
                Item::Engine(session,mut after,batch)=>{
                    let rows:Vec<Value>=serde_json::from_slice(&batch.rows)?;
                    for mut row in rows {
                        let seq=row["seq"].as_u64().unwrap_or_default();
                        if seq>after+1 {emit("gap",json!({"session":session,"from":after+1,"through":seq-1}))?;}
                        after=seq;
                        if let Some(id)=row.get("call").and_then(Value::as_str).and_then(|s|s.parse::<u64>().ok()) { row["call"]=id.into(); }
                        row["session_id"]=session.into();
                        emit("engine",row)?;
                    }
                    if batch.through>after {emit("gap",json!({"session":session,"from":after+1,"through":batch.through}))?;}
                }
                Item::End=>{emit("end",Value::Null)?; break}
            }
            out.flush()?;
        }
        out.flush()
    }
}

fn estimated(v:&Value)->usize {
    match v {
        Value::String(s)=>s.len()+32,
        Value::Array(items)=>items.iter().map(estimated).sum::<usize>()+32,
        Value::Object(map)=>map.iter().map(|(k,v)|k.len()+estimated(v)).sum::<usize>()+32,
        _=>32,
    }
}
fn redact(v:&mut Value) {
    match v {
        Value::Object(map)=>for (k,item) in map {
            match k.to_ascii_lowercase().as_str() {
                "session" if item.is_string()=>*item=json!("[redacted]"),
                "authorization"|"aidbg-session"|"x-aidbg-token"|"token"|"password"|"api_key"|"web_token"|"endpoint"=>*item=json!("[redacted]"),
                _=>redact(item)
            }
        },
        Value::Array(rows)=>for row in rows {redact(row)},
        Value::String(s) if s.starts_with('{') && ["session","token","password","api_key","authorization","endpoint"].iter().any(|k|s.contains(k))=>{
            if let Ok(mut nested)=serde_json::from_str::<Value>(s) {
                let original=nested.clone();
                redact(&mut nested);
                if original!=nested {*s=nested.to_string();}
            }
        }
        _=>{}
    }
}

// Record only complete JSON-RPC frames accepted by the corresponding stream.
pub struct Tap<T>{stream:T,audit:Option<Audit>,line:Vec<u8>,overflow:bool}
impl<T> Tap<T>{
    pub fn new(stream:T,audit:Option<Audit>)->Self{Self{stream,audit,line:Vec::new(),overflow:false}}
    fn push(&mut self,kind:&'static str,bytes:&[u8]){
        let Some(log)=&self.audit else {return};
        for segment in bytes.split_inclusive(|&b|b==b'\n') {
            self.overflow|=self.line.len()+segment.len()>LIMIT/2;
            if !self.overflow { self.line.extend_from_slice(segment); }
            if segment.last()==Some(&b'\n') {
                let line=std::mem::take(&mut self.line);
                if self.overflow {log.data("gap",json!({"oversize":kind}));}
                else {log.send(line.capacity(),||Item::Wire(kind,line));}
                self.overflow=false;
            }
        }
    }
}
impl<T:AsyncRead+Unpin> AsyncRead for Tap<T>{
    fn poll_read(mut self:Pin<&mut Self>,cx:&mut Context<'_>,buf:&mut ReadBuf<'_>)->Poll<io::Result<()>>{
        let pos=buf.filled().len();
        let result=Pin::new(&mut self.stream).poll_read(cx,buf);
        if let Poll::Ready(Ok(()))=result {self.push("mcp_in",&buf.filled()[pos..]);}
        result
    }
}
impl<T:AsyncWrite+Unpin> AsyncWrite for Tap<T>{
    fn poll_write(mut self:Pin<&mut Self>,cx:&mut Context<'_>,buf:&[u8])->Poll<io::Result<usize>>{
        let result=Pin::new(&mut self.stream).poll_write(cx,buf);
        if let Poll::Ready(Ok(n))=result {self.push("mcp_out",&buf[..n]);}
        result
    }
    fn poll_flush(mut self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{Pin::new(&mut self.stream).poll_flush(cx)}
    fn poll_shutdown(mut self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{Pin::new(&mut self.stream).poll_shutdown(cx)}
}

pub struct Feed {
    pub log:Audit, pub session:u64,
    cursor:Mutex<u64>,
}
impl Feed {
    pub fn new(log:Audit)->Self {
        Self{session:log.next(),log,cursor:Mutex::new(0)}
    }
    pub async fn poll(&self,conn:&Connection,end:bool)->std::result::Result<(),Status>{
        let mut cursor=self.cursor.lock().await;
        for _ in 0..16 {
            let mut req=Request::new(AuditCursor{after:*cursor,end});
            req.metadata_mut().insert("aidbg-session",conn.session.clone());
            let batch=tokio::time::timeout(Duration::from_secs(1),conn.client.clone().read_audit(req)).await
                .map_err(|_| Status::deadline_exceeded("audit reader timed out"))??.into_inner();
            if *cursor==0 && !end && batch.through==0 {return Ok(())}
            let through=batch.through;
            let more=batch.more;
            if through>*cursor {
                if *cursor==0 {self.log.data("server_clock",json!({"session_id":self.session,"unix_us":batch.unix_us}));}
                self.log.send(batch.rows.len(),||Item::Engine(self.session,*cursor,batch));
                *cursor=through;
            }
            if !more {return Ok(())}
        }
        Err(Status::resource_exhausted("audit backlog"))
    }
    pub async fn drain(&self,conn:&Connection) {
        if let Err(e)=self.poll(conn,true).await {
            self.log.data("gap",json!({"session_id":self.session,"final_read":e.code().to_string()}));
        }
    }
}

#[derive(clap::Subcommand)]
pub enum Command {
    /// Print an offline summary with record numbers for investigation.
    Report { path: PathBuf },
}

mod impact;

pub fn report(path:PathBuf)->Result<()> {
    use std::io::BufRead;
    let mut calls=0;
    let mut scripts=0;
    let mut check_errors=0;
    let mut failed=0;
    let mut writes=0;
    let mut c_compiles=0;
    let mut c_completed=0;
    let mut c_dispatched=0;
    let mut c_returned=0;
    let mut c_unknown=0;
    let mut c_hits=0;
    let mut c_delivered=0;
    let mut c_released=0;
    let mut c_failures=Vec::new();
    let mut callbacks=0;
    let mut reply_error=None;
    let mut errors=BTreeMap::new();
    let mut gaps=0;
    let mut impact = impact::Impact::default();
    let mut ended=false;
    let mut previous=0;
    let mut holds=0;
    let mut exits=Vec::new();
    for line in io::BufReader::new(std::fs::File::open(path)?).lines(){
        let Ok(row)=serde_json::from_str::<Value>(&line?) else {gaps+=1;ended=false;impact.gap();continue};
        let n=row["n"].as_u64().ok_or("missing audit record number")?;
        if previous+1!=n {gaps+=1;impact.gap();}
        previous=n;
        let data=&row["data"];
        ended=row["kind"]=="end";
        if row["kind"] == "engine" { impact.observe(data, n); }
        match row["kind"].as_str() {
            Some("start") if data["format"]!=1=>return Err("unknown audit format".into()),
            Some("mcp_in") if data["method"]=="tools/call"=>calls+=1,
            Some("source")=>scripts+=1,
            // Older servers only surfaced callback exceptions through the
            // bounded output window. Repeated windows are not distinct hits.
            Some("raw_reply") if reply_error.is_none()=>{
                if let Some(row)=data["reply"]["output"].as_array()
                    .and_then(|rows|rows.iter().find(|row|row["value"]["kind"]=="callback_error")) {
                    let value=&row["value"];
                    let message=value["message"].as_str().or_else(||value["error"].as_str()).unwrap_or_default();
                    reply_error=Some((n,value["file"].clone(),value["line"].clone(),
                        Value::from(&message[..message.floor_char_boundary(512)])));
                }
            }
            Some("check") if data["result"]["compiled"]!=true=>check_errors+=1,
            Some("gap")=>{gaps+=1;impact.gap();}
            Some("engine")=>match data["event"].as_str(){
                Some("script") if data["state"]=="failed"=>failed+=1,
                Some("c_compile")=>c_compiles+=1,
                Some("c_failure") if c_failures.len()<20=>c_failures.push((n,data["script"].clone(),data["stage"].clone(),data["message"].clone())),
                Some("c_execution") if data["state"]=="completed"=>c_completed+=1,
                Some("c_hit")=>match data["state"].as_str(){
                    Some("observed")=>c_hits+=1,
                    Some("delivered")=>c_delivered+=1,
                    Some("released")=>c_released+=1,
                    _=>{}
                }
                Some("c_call")=>match data["state"].as_str(){
                    Some("dispatch")=>c_dispatched+=1,
                    Some("returned")=>c_returned+=1,
                    Some("unknown")=>c_unknown+=1,
                    _=>{}
                }
                Some("callback") if data["state"]=="begin"=>callbacks+=1,
                Some("callback_error")=>{
                    let key=(data["session_id"].as_u64(),data["probe"].as_u64(),data["tid"].as_i64());
                    let entry=errors.entry(key).or_insert_with(||(0usize,n,data["message"].clone()));
                    entry.0+=1;
                }
                Some("memory") if data["write"]==true=>writes+=1,
                Some("input") if data["state"]=="waiting" && data["tid"].is_number()=>holds+=1,
                Some("thread") if data["state"]=="exited" && data["tid"]==data["pid"] => {
                    let tid=data["tid"].as_i64().ok_or("missing TID")?;
                    exits.push((n,tid,data["reason"].clone(),data["detail"].clone()));
                }
                _=>{}
            }
            _=>{}
        }
    }
    println!("MCP calls {calls}, scripts {scripts}, check errors {check_errors}, failed scripts {failed}");
    if c_compiles>0 || c_completed>0 || c_dispatched>0 || !c_failures.is_empty() {
        println!("C plans {c_compiles}, completed programs {c_completed}");
        println!("C hits observed {c_hits}, delivered {c_delivered}, released {c_released}");
        println!("C native calls dispatched {c_dispatched}, returned {c_returned}, unknown {c_unknown}");
        if c_unknown>0 {println!("HIGH Unknown native call result. Verify side effects before any new invocation.")}
        for (n,script,stage,message) in c_failures {
            println!("C program {script} failed during {stage}, record {n}  {message}");
        }
    }
    if errors.is_empty() && let Some((n,file,line,message))=reply_error {
        println!("Callback events {callbacks}, callback error count unknown");
        println!("HIGH callback error in raw reply, record {n}, {file}:{line}: {message}");
    } else if callbacks>0 || !errors.is_empty() {
        println!("Callback events {callbacks}, recorded callback errors {}",errors.values().map(|e|e.0).sum::<usize>());
    }
    for ((session,probe,tid),(count,first,message)) in errors {
        let probe=probe.map_or_else(||"no probe".to_owned(),|id|format!("probe {id}"));
        println!("HIGH callback error x{count}, session {}, {probe}, TID {}, first record {first}: {message}",
            session.unwrap_or_default(),tid.unwrap_or_default());
    }
    println!("Memory writes {writes}");
    if holds>0 {println!("Input waits holding a thread {holds}")}
    let unpaired = impact.report();
    for (n,tid,reason,detail) in exits {println!("PID {tid} exited ({reason} {detail}), record {n}");}
    println!("Unpaired stops {unpaired}, gaps {gaps}, end marker {ended}");
    if gaps>0 || !ended {println!("Incomplete audit. Missing events cannot establish target state.");}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_writer_queue_never_waits_or_builds_oversized_payloads() {
        // No consumer until the producer has finished. A blocking send would deadlock.
        let (tx,rx)=mpsc::sync_channel(1);
        let log=Audit(Arc::new(Inner{tx,start:Instant::now(),bytes:0.into(),lost:0.into(),next:1.into(),secrets:Default::default()}));
        log.data("first",Value::Null);
        log.send(LIMIT,||panic!("payload must not be copied"));
        for _ in 0..10000 {log.data("skipped",Value::Null);}
        assert_eq!(log.0.bytes.load(Relaxed),128);
        assert_eq!(log.0.lost.load(Relaxed),10001);
        let writer=log.clone();
        let thread=std::thread::spawn(move||{
            let mut bytes=Vec::new();
            writer.write(rx,&mut bytes).unwrap();
            bytes
        });
        log.close();
        let rows=String::from_utf8(thread.join().unwrap()).unwrap();
        assert!(rows.contains("\"dropped_items\":10001"));
        assert!(rows.find("\"first\"").unwrap() < rows.find("\"gap\"").unwrap());
        assert!(rows.contains("\"kind\":\"end\""));
    }

    #[test]
    fn mask_credentials_but_preserve_session_state() {
        let mut input=json!({"session":{"moreOutput":true},"arguments":{"session":"secret","endpoint":"http://token@host"},
            "authorization":{"token":"secret"},"content":[{"text":"{\"password\":\"secret\"}"}]});
        redact(&mut input);
        assert!(!input.to_string().contains("secret"));
        assert_eq!(input["session"]["moreOutput"],true);

    }
}
