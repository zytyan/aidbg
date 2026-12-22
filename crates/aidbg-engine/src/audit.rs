//! Session-local flight recorder. The ptrace thread never serializes a row,
//! waits for a reader or does file/network IO. Only the RPC reader owns history.
use std::{cell::RefCell, collections::VecDeque, sync::{Arc,Mutex,atomic::{AtomicU64,Ordering},mpsc}, time::{Instant,SystemTime,UNIX_EPOCH}};
use serde::Serialize;

const CAPACITY: usize = 8192;
const BATCH: usize = 1024;
// Keep room for failures even when ordinary tracing floods a polling interval.
const RESERVED: usize = 64;

#[derive(Serialize,Clone)]
#[serde(tag="event",rename_all="snake_case")]
pub enum Event {
    Command { name: &'static str, script: Option<u64> },
    Target { generation:u64, pid:Option<i32> },
    Script { script:u64, state:&'static str },
    Scope { scope:u64, tid:i32, state:&'static str },
    Callback { callback:u64, tid:i32, probe:Option<u64>, state:&'static str },
    CallbackError { callback:u64, tid:i32, probe:Option<u64>, message:String },
    Signal { tid:i32, number:i32, policy:&'static str },
    Input { handler:u64, script:Option<u64>, tid:Option<i32>, state:&'static str },
    Step { tid:i32, step:u64, state:&'static str, mode:&'static str, address:Option<u64> },
    CallDuration {tid:i32, address:u64, elapsed_us:u64},
    ExprCall {tid:i32, address:u64, state:&'static str},
    Api { name:&'static str, ok:bool },
    ReadVector { ranges:usize, bytes:usize },
    Memory { write:bool, address:u64, length:usize, sample:[u8;16], sampled:usize },
    Action { script:u64, line:u64, action:&'static str, tid:Option<i32>, probe:Option<u64>,detail:Option<String> },
    Thread { pid:i32, tid:i32, identity:u64, state:&'static str, reason:&'static str, detail:Option<u64> },
}

#[derive(Clone,Serialize)]
struct Row {
    seq:u64,
    us:u64,
    #[serde(skip_serializing_if="Option::is_none")]
    call:Option<Arc<str>>,
    #[serde(flatten)]
    event:Event,
}
struct Reader {
    rx:mpsc::Receiver<Row>,
    history:VecDeque<Row>,
}
pub struct Log {
    epoch:Instant,
    pub unix_us:u64,
    enabled_until:AtomicU64,
    seq:AtomicU64,
    drained:AtomicU64,
    buffer:std::sync::OnceLock<(mpsc::SyncSender<Row>,Mutex<Reader>)>,
}
impl Default for Log {
    fn default() -> Self {

        Self { epoch:Instant::now(), unix_us:SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as u64,
            enabled_until:AtomicU64::new(0), seq:AtomicU64::new(0), drained:AtomicU64::new(0), buffer:Default::default() }
    }
}

thread_local! {
    static LOG: RefCell<Option<Arc<Log>>> = const { RefCell::new(None) };
    static CALL: RefCell<Option<Arc<str>>> = const { RefCell::new(None) };
}
pub fn install(log:Arc<Log>) { LOG.set(Some(log)); }
pub struct Call(Option<Arc<str>>);
pub fn current_call() -> Option<Arc<str>> { CALL.with_borrow(Clone::clone) }
pub fn enter(id:Option<Arc<str>>) -> Call { Call(CALL.replace(id)) }
impl Drop for Call { fn drop(&mut self) { CALL.set(self.0.take()); } }

#[inline]
pub fn record(make:impl FnOnce()->Event) { enqueue(false,make); }

pub fn callback_error(callback:u64,tid:i32,probe:Option<u64>,message:&str) {
    enqueue(true,||Event::CallbackError {callback,tid,probe,
        message:message[..message.floor_char_boundary(512)].to_owned()});
}

#[inline]
fn enqueue(priority:bool,make:impl FnOnce()->Event) {
    LOG.with_borrow(|log| {
        if let Some(log)=log {
            let until=log.enabled_until.load(Ordering::Relaxed);
            if until==0 {return}
            let us=log.epoch.elapsed().as_micros() as u64;
            if us>=until {return}
            let seq=log.seq.load(Ordering::Relaxed)+1;
            let Some((tx,_))=log.buffer.get() else {return};
            if priority || seq.saturating_sub(log.drained.load(Ordering::Acquire))<=CAPACITY as u64 {
                let _=tx.try_send(Row{seq,us,call:CALL.with_borrow(Clone::clone),event:make()});
            }
            // Single producer. Publish the watermark only after the enqueue attempt.
            log.seq.store(seq,Ordering::Release);
        }
    });
}
pub fn memory(write:bool,address:u64,bytes:&[u8]) {
    record(|| {
        let mut sample=[0;16];
        let sampled=bytes.len().min(sample.len());
        sample[..sampled].copy_from_slice(&bytes[..sampled]);
        Event::Memory{write,address,length:bytes.len(),sample,sampled}
    });
}
impl Log {
    // Re-read by sequence on reconnect. Holes and missing tails are observable
    // even when a full queue never receives another successful write.
    pub fn read(&self, after:u64, end:bool) -> (Vec<u8>,u64,bool) {
        let (_,reader)=self.buffer.get_or_init(||{
            let (tx,rx)=mpsc::sync_channel(CAPACITY+RESERVED);
            (tx,Mutex::new(Reader{rx,history:VecDeque::new()}))
        });
        let mut reader=reader.lock().unwrap();
        self.enabled_until.store(if end {0} else {self.epoch.elapsed().as_micros() as u64+30_000_000},Ordering::Relaxed);
        let watermark=self.seq.load(Ordering::Acquire);
        if watermark==after {return (b"[]".to_vec(),after,false)}
        for _ in 0..CAPACITY+RESERVED {
            let Ok(row)=reader.rx.try_recv() else {break};
            if reader.history.len()==CAPACITY {reader.history.pop_front();}
            reader.history.push_back(row);
        }
        self.drained.store(watermark,Ordering::Release);
        let at=reader.history.partition_point(|row|row.seq<=after);
        let rows=reader.history.range(at..).take(BATCH).cloned().collect::<Vec<_>>();
        let more=at+rows.len()<reader.history.len();
        let last=rows.last().map_or(after,|r|r.seq);
        drop(reader);
        (serde_json::to_vec(&rows).unwrap(), if more {last} else {last.max(watermark)},more)
    }
}

#[test]
fn bounded_overflow_and_replay() {
    let log=Arc::new(Log::default());
    install(log.clone());
    let push=||record(|| Event::Script{script:4,state:"completed"});
    push();
    assert_eq!(log.read(0,false).1,0);
    for _ in 0..CAPACITY+17 {push();}
    let first=log.read(0,false);
    assert!(first.2);
    assert_eq!(first.0,log.read(0,false).0);
    let mut next=first.1;
    loop {
        let (_,last,more)=log.read(next,false);
        next=last;
        if !more {break}
    }
    assert_eq!(next,CAPACITY as u64+17);
    log.read(next,true);
    push();
    assert_eq!(log.seq.load(Ordering::Relaxed),next);
}

#[test]
fn callback_error_survives_regular_queue_overflow() {
    let log=Arc::new(Log::default());
    install(log.clone());
    log.read(0,false);
    for _ in 0..CAPACITY+1 {record(||Event::Api{name:"read",ok:true});}
    callback_error(23,42,Some(9),&"失败".repeat(200));
    let (batch,end,_)=log.read(CAPACITY as u64,false);
    let rows:serde_json::Value=serde_json::from_slice(&batch).unwrap();
    assert_eq!(end,CAPACITY as u64+2);
    assert_eq!(rows[0]["event"],"callback_error");
    assert_eq!(rows[0]["probe"],9);
    assert!(rows[0]["message"].as_str().unwrap().len()<=512);
}
