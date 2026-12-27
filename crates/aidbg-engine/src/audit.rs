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
    Scope { script:u64, scope:u64, tid:i32, state:&'static str },
    CHit {script:u64,probe:u64,tid:i32,identity:u64,sequence:u64,address:u64,state:&'static str,elapsed_us:u64},
    CFailure {script:u64,stage:&'static str,message:String},
    Signal { tid:i32, number:i32, policy:&'static str },
    Step { tid:i32, step:u64, state:&'static str, mode:&'static str, address:Option<u64> },
    CallDuration {tid:i32, address:u64, elapsed_us:u64},
    NativeFrame {tid:i32,address:u64,original_sp:u64,entry_sp:u64,return_sp:u64,stack_bytes:usize},
    ExprCall {tid:i32, address:u64, state:&'static str},
    CCompile {script:u64,site:usize,unit:u64,dynamic:bool,parse_us:u64,lower_us:u64,optimize_us:u64,emit_us:u64,
        resolve_us:u64,types_us:u64,queries:u32,names:u32,fields:u32,alignments:u32,
        indexed_names:u64,name_dies:u64,member_dies:u64,stack:usize,ops:usize},
    CExecution {script:u64,site:usize,unit:u64,execution:u64,context:u64,tid:Option<i32>,state:&'static str,
        bind_us:u64,map_us:u64,vm_us:u64,reads:u64,bytes:u64,logical_reads:u64,fallback_reads:u64,yields:u32,
        shared_read:u64,shared_written:u64,calls:u32,ops:u64,statics:usize,output_bytes:u64,output_us:u64},
    CCall {script:u64,execution:u64,context:u64,tid:i32,identity:u64,function:String,address:u64,state:&'static str,elapsed_us:u64},
    CMapping {tid:i32,backend:&'static str,state:&'static str,start:u64,bytes:usize,elapsed_us:u64,detail:Option<String>},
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
    through:u64,
}
pub struct Log {
    epoch:Instant,
    pub unix_us:u64,
    enabled_until:AtomicU64,
    queued:AtomicU64,
    missed:AtomicU64,
    buffer:std::sync::OnceLock<(mpsc::SyncSender<Row>,Mutex<Reader>)>,
}
impl Default for Log {
    fn default() -> Self {

        Self { epoch:Instant::now(), unix_us:SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as u64,
            enabled_until:AtomicU64::new(0), queued:AtomicU64::new(0), missed:AtomicU64::new(0), buffer:Default::default() }
    }
}

thread_local! {
    static LOG: RefCell<Option<Arc<Log>>> = const { RefCell::new(None) };
    static CALL: RefCell<Option<Arc<str>>> = const { RefCell::new(None) };
}
pub fn current_log()->Option<Arc<Log>> { LOG.with_borrow(Clone::clone) }
pub fn install(log:Arc<Log>) { LOG.set(Some(log)); }
pub struct Call(Option<Arc<str>>);
pub fn current_call() -> Option<Arc<str>> { CALL.with_borrow(Clone::clone) }
pub fn enter(id:Option<Arc<str>>) -> Call { Call(CALL.replace(id)) }
impl Drop for Call { fn drop(&mut self) { CALL.set(self.0.take()); } }

#[inline]
pub fn record(make:impl FnOnce()->Event) { enqueue(false,make); }

pub fn c_failure(script:u64,stage:&'static str,message:&str) {
    enqueue(true,||Event::CFailure {script,stage,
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
            let Some((tx,_))=log.buffer.get() else {return};
            // A session may have several producers. Number rows only at the
            // single consumer, in delivery order. Carry holes on the next
            // row, including failures sent through the reserved slots.
            let cap=(if priority {CAPACITY+RESERVED} else {CAPACITY}) as u64;
            if log.queued.load(Ordering::Relaxed)>=cap {
                log.missed.fetch_add(1,Ordering::Relaxed);
                return
            }
            let event=make();
            if log.queued.fetch_add(1,Ordering::AcqRel)>=cap {
                log.queued.fetch_sub(1,Ordering::Release);
                log.missed.fetch_add(1,Ordering::Relaxed);
                return
            }
            let missed=log.missed.swap(0,Ordering::AcqRel);
            if tx.try_send(Row{seq:missed,us,call:CALL.with_borrow(Clone::clone),event}).is_err() {
                log.missed.fetch_add(missed+1,Ordering::Relaxed);
                log.queued.fetch_sub(1,Ordering::Release);
            }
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
            (tx,Mutex::new(Reader{rx,history:VecDeque::new(),through:0}))
        });
        let mut reader=reader.lock().unwrap();
        self.enabled_until.store(if end {0} else {self.epoch.elapsed().as_micros() as u64+30_000_000},Ordering::Relaxed);
        for _ in 0..CAPACITY+RESERVED {
            let Ok(mut row)=reader.rx.try_recv() else {break};
            self.queued.fetch_sub(1,Ordering::Release);
            reader.through+=row.seq+1;
            row.seq=reader.through;
            if reader.history.len()==CAPACITY {reader.history.pop_front();}
            reader.history.push_back(row);
        }
        if self.queued.load(Ordering::Acquire)==0 {
            reader.through+=self.missed.swap(0,Ordering::AcqRel);
        }
        let watermark=reader.through;
        if watermark==after {return (b"[]".to_vec(),after,false)}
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
    assert_eq!(log.read(next,true).1,next);
}

#[test]
fn c_failure_survives_regular_queue_overflow() {
    let log=Arc::new(Log::default());
    install(log.clone());
    log.read(0,false);
    for _ in 0..CAPACITY+1 {record(||Event::Script{script:4,state:"running"});}
    c_failure(23,"running",&"失败".repeat(200));
    let (batch,end,_)=log.read(CAPACITY as u64,false);
    let rows:serde_json::Value=serde_json::from_slice(&batch).unwrap();
    assert_eq!(end,CAPACITY as u64+2);
    assert_eq!(rows[0]["event"],"c_failure");
    assert_eq!(rows[0]["script"],23);
    assert!(rows[0]["message"].as_str().unwrap().len()<=512);
}


#[test]
fn concurrent_writers_get_unique_replayable_sequences() {
    let log=Arc::new(Log::default());
    log.read(0,false);
    let barrier=Arc::new(std::sync::Barrier::new(4));
    let mut workers=Vec::new();
    for script in 1..=4 {
        let log=log.clone();
        let barrier=barrier.clone();
        workers.push(std::thread::spawn(move||{
            install(log);
            barrier.wait();
            for _ in 0..800 {record(||Event::Script{script,state:"running"})}
        }));
    }
    for worker in workers {worker.join().unwrap()}
    let mut next=0;
    let mut counts=[0;4];
    loop {
        let (data,through,more)=log.read(next,false);
        assert_eq!(data,log.read(next,false).0);
        let batch:Vec<serde_json::Value>=serde_json::from_slice(&data).unwrap();
        for row in batch {
            next+=1;
            assert_eq!(row["seq"],next);
            counts[row["script"].as_u64().unwrap() as usize-1]+=1;
        }
        assert_eq!(next,through);
        if !more {break}
    }
    assert_eq!(counts,[800;4]);
}
