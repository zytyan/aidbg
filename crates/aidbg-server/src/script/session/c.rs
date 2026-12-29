//! Session-local C task admission and lifecycle. The ptrace worker alone
//! commits compiled plans, changes the target and settles cleanup obligations.
use super::*;
use aidbg_c::{Control,Info,Location,Site,Window,BreakKind,PauseScope,Definitions,Program,Step};
use aidbg_engine::script::session::inferior::{CWindow,BeforeDispatch,CallValue,scalar_width};
use aidbg_model::{Bytes,VAddr};
use crate::audit::{self,Event};
mod control;
mod driver;
mod journal;
mod prepare;
mod storage;
use prepare::{Plan,Compiled};
pub(super) use journal::Until;
use control::Scope;
pub(super) use control::Cause;

const CHECKS:usize=4;
const CLIENT_GRACE:Duration=Duration::from_secs(6);
const TASK_LIMIT:Duration=Duration::from_secs(30);

fn page()->usize {
    static SIZE:std::sync::LazyLock<usize>=std::sync::LazyLock::new(||{
        // SAFETY: a process-wide constant. Fail closed on an invalid value.
        usize::try_from(unsafe{nix::libc::sysconf(nix::libc::_SC_PAGESIZE)}).ok()
            .filter(|v|v.is_power_of_two() && (4096..=65536).contains(v)).unwrap_or(0)
    });
    *SIZE
}

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) struct Stamp {
    generation:u64,
    lookup:u64,
    types:u64,
    storage:u64,
}

impl Stamp {
    fn current(s:&State)->Self {
        Self{generation:s.generation,lookup:s.lookup_generation,types:s.type_revision,storage:s.c.epoch}
    }
    fn check(self,s:&State)->Result<()> {
        if self!=Self::current(s){
            return Err(error("C_PROGRAM_STALE: the target, debug information or C storage changed. Submit a new program for the current target."));
        }
        Ok(())
    }
}
#[derive(Clone,Copy,PartialEq,Eq,serde::Serialize,Debug)]
#[serde(rename_all="snake_case")]
enum Role { Reader,Observer,Exclusive }
impl Role {
    fn conflicts(self,other:Self)->bool{
        self==other || self==Self::Exclusive || other==Self::Exclusive
    }
}

#[derive(Default,Clone)]
struct Admission {
    serial:[u64;3],
    occupied:Vec<(Role,u64)>,
}

#[derive(Default)]
pub(super) struct Session {
    defs:Definitions,
    frames:BTreeMap<u64,Arc<target::CFramePlan>>,
    revision:u64,
    epoch:u64,
    next:u64,
    next_scope:u64,
    serial:[u64;3],
    tasks:BTreeMap<u64,Task>,
    waiters:Vec<journal::Waiter>,
    history:journal::History,
    requests:BTreeMap<String,(u64,[u8;32])>,
    gate:Arc<storage::Gate>,
    pauses:control::Budget,
    quarantined:Option<String>,
}

impl Session {
    fn admission(&self)->Admission {
        Admission{serial:self.serial,occupied:self.tasks.values().filter_map(|t|Some((t.role?,t.id))).collect()}
    }
    fn admit(&mut self,attempt:&Admission,role:Role)->Result<()> {
        let current=self.admission();
        if let Some((_,id))=attempt.occupied.iter().chain(&current.occupied).find(|(r,_)|r.conflicts(role)){
            return Err(busy(*id))
        }
        for r in [Role::Reader,Role::Observer,Role::Exclusive] {
            if r.conflicts(role) && attempt.serial[r as usize]!=current.serial[r as usize] {
                return Err(error("C_TARGET_BUSY: another submission acquired this resource during compilation. No actions started."))
            }
        }
        self.serial[role as usize]+=1;
        Ok(())
    }
    pub fn invalidate(&mut self) {
        self.epoch+=1;
        self.revision+=1;
        self.defs=Definitions::default();
        self.frames.clear();
        self.quarantined=None;
        self.gate.set(false);
        self.pauses=Default::default();
        for t in self.tasks.values_mut() {t.fail("stale","C_PROGRAM_STALE: the target address space changed")}
    }
    pub fn active_ids(&self)->Vec<u64>{self.tasks.keys().copied().collect()}
    pub fn require_idle(&self)->Result<()> {
        if let Some(msg)=&self.quarantined{return Err(error(msg.clone()))}
        if let Some(id)=self.tasks.keys().next(){return Err(busy(*id))}
        Ok(())
    }
    pub fn held(&self)->bool{self.tasks.values().any(|t|t.scope.held())}
    pub fn defer_waiters(&self)->bool{
        // A native function can block indefinitely. Its status still has to
        // be observable while the dispatcher is waiting for its return.
        self.tasks.values().any(|t|t.scope.held() && t.native.is_none() && t.phase!="recovering")
    }
    pub fn status(&self)->Option<String> {
        let mut lines=vec![];
        if let Some(msg)=&self.quarantined{lines.push(msg.clone())}
        if !self.tasks.is_empty() {lines.push(format!("Active scripts: {}", self.tasks.keys().map(u64::to_string).collect::<Vec<_>>().join(", ")))}
        for t in self.tasks.values() {lines.push(t.summary().to_string())}
        for row in self.history.recent() {
            lines.push(format!("script {} {} request_id={} rc={} records={}",row["script_id"],row["phase"].as_str().unwrap_or_default(),
                row["request_id"].as_str().unwrap_or_default(),row["rc"],row["last_seq"]))
        }
        let names=self.defs.names();
        if !names.is_empty(){lines.push(format!("C definitions: {} ({} bytes)",names.join(", "),self.defs.bytes()))}
        (!lines.is_empty()).then(||lines.join("\n"))
    }
    pub fn summaries(&self)->Value {
        json!({"active":self.tasks.values().map(Task::summary).collect::<Vec<_>>(),
            "recent":self.history.recent().collect::<Vec<_>>(),"definitions":self.defs.names(),
            "generation":self.epoch,"quarantine":self.quarantined})
    }
    pub fn cancel(&mut self,id:u64,reason:&str) {
        if let Some(t)=self.tasks.get_mut(&id){t.fail("cancelled",reason)}
    }
    pub fn retired(&mut self,tid:i32){
        for t in self.tasks.values_mut(){
            if t.tid==Some(tid) || t.scope.owns(tid){t.fail("stale",format!("C_THREAD_STALE: thread {tid} exited"))}
        }
    }
    pub fn shutdown_ready(&self)->bool{self.tasks.values().all(|t|t.phase=="call_unknown" && !t.scope.held())}
    pub fn cancel_all(&mut self,reason:&str) {
        for task in self.tasks.values_mut(){task.fail("cancelled",reason)}
    }
    pub fn fault(&mut self,reason:&str){
        for task in self.tasks.values_mut(){task.fail("failed",reason)}
    }
}

fn busy(id:u64)->Box<dyn std::error::Error+Send+Sync>{
    error(format!("C_TARGET_BUSY: script {id} owns the target resource. Use script_wait or script_cancel with script_id {id}, then check status."))
}
struct Native {
    tid:i32,
    identity:u64,
    name:String,
    address:u64,
    since:Instant,
    started:Arc<AtomicBool>,
    counted:bool,
}

struct Task {
    id:u64,
    request_id:String,
    file:Option<String>,
    tid:Option<i32>,
    identity:Option<u64>,
    stamp:Stamp,
    revision:u64,
    attempt:Admission,
    role:Option<Role>,
    audit:Option<Arc<str>>,
    phase:&'static str,
    since:Instant,
    work_until:Instant,
    waiting_since:Option<Instant>,
    cancel:Arc<AtomicBool>,
    failure:Option<(&'static str,&'static str,String)>,
    retry:Option<Instant>,
    recovery:Option<String>,
    timing:Option<crate::snapshot_timing::AsyncWait>,
    checking:Option<oneshot::Receiver<Result<Compiled>>>,
    text:String,
    plan:Option<Arc<Plan>>,
    reader:Option<target::CReader>,
    window:Option<CWindow>,
    vm:Option<Box<aidbg_c::Execution>>,
    jobs:driver::Jobs,
    native:Option<Native>,
    output:storage::Output,
    journal:journal::Journal,
    scope:Scope,
    round:u64,
    published:Vec<String>,
    dispatched:u32,
    completed:u32,
    unknown:bool,
    bind_us:u64,
    map_us:u64,
    compile_us:u64,
    rc:Option<i32>,
    finished:bool,
}

impl Task {
    fn phase(&mut self,phase:&'static str) {
        if self.phase==phase{return}
        // Idle listening has its own deadline. Charge compilation, handlers
        // and all other work against the original task budget.
        if let Some(start)=self.waiting_since.take(){self.work_until+=start.elapsed();}
        if phase=="waiting"{self.waiting_since=Some(Instant::now());}
        self.phase=phase;
        audit::record(||Event::Script{script:self.id,state:phase});
    }
    fn fail(&mut self,state:&'static str,message:impl Into<String>) {
        if self.failure.is_none(){self.failure=Some((state,self.phase,message.into()))}
        self.cancel.store(true,Ordering::Release);
    }
    fn summary(&self)->Value{
        let stats=self.vm.as_ref().map(|vm|vm.stats).unwrap_or_default();
        let mut data=json!({
            "script_id":self.id,"request_id":self.request_id,"accepted":true,"phase":self.phase,"status":self.phase,
            "terminal":self.finished,"tid":self.tid,"role":self.role,"file":self.file,
            "active":self.scope.active(self.round,self.tid),"round":self.round,"last_seq":self.journal.seq(),
            "rc":self.rc,"definitions":self.published,"elapsed_ms":self.since.elapsed().as_millis() as u64,
            "cancel_requested":self.failure.as_ref().is_some_and(|(s,_,_)|*s=="cancelled"),
            "calls":{"dispatched":self.dispatched,"returned":self.completed,
                "pending":self.native.as_ref().map(|n|&n.name),"unknown":self.unknown},
            "restored":self.finished && !self.unknown,"recovery":self.recovery,
            "pauses":self.scope.pauses,"hits":self.scope.hit_summary(),
            "compile_us":self.compile_us,"bind_us":self.bind_us,"map_us":self.map_us,
            "vm_us":stats.elapsed.as_micros() as u64,"reads":stats.remote_reads,"bytes":stats.remote_bytes,
            "shared_read":stats.shared_read,"shared_written":stats.shared_written,
        });
        if let Some((_,stage,msg))=&self.failure {data["error"]=json!(msg);data["failed_at"]=json!(stage)}
        data
    }
    fn guard(&self,s:&mut State)->Result<()> {
        self.stamp.check(s)?;
        if let Some(tid)=self.tid && (s.target_mut()?.inspect_checked_identity(tid).ok()!=self.identity || self.identity.is_none()){
            return Err(error(format!("C_THREAD_STALE: thread {tid} changed or exited")))
        }
        if self.cancel.load(Ordering::Acquire) || s.cancelled.load(Ordering::Acquire){return Err(error("C_CANCELLED: task cancelled"))}
        Ok(())
    }
}

fn fingerprint(req:&CRunRequest)->[u8;32]{
    use sha2::{Digest,Sha256};
    let mut hasher=Sha256::new();
    let (kind,src)=match req.source.as_ref(){
        Some(c_run_request::Source::Src(s))=>(1,s.as_str()),
        Some(c_run_request::Source::Server(s))=>(2,s.as_str()),
        None=>(0,""),
    };
    hasher.update([kind]);
    for v in [src,req.client_file.as_deref().unwrap_or(""),req.until.as_str()] {
        hasher.update((v.len() as u64).to_le_bytes());
        hasher.update(v.as_bytes());
    }
    hasher.update(req.tid.unwrap_or_default().to_le_bytes());
    hasher.finalize().into()
}

impl State {
    pub(super) fn submit_c(&mut self,req:CRunRequest,observer:Option<CheckObserver>,reply:oneshot::Sender<ToolReply>,timing:Option<&mut crate::snapshot_timing::Report>) {
        let ms=req.result_wait_ms;
        let until=if ms==0{Until::Accepted}else if req.until=="armed"{Until::Armed}else{Until::Done};
        let previous=self.c.next;
        match self.accept_c(req,observer) {
            Ok(id)=>{
                if id>previous && let Some(report)=timing && let Some(task)=self.c.tasks.get_mut(&id) {
                    task.timing=report.accepted(id);
                }
                self.observe(id,until,ms,reply)
            }
            Err(e)=>self.send_observation(reply,Ok(json!({"accepted":false,"status":"rejected","error":e.to_string()}))),
        }
    }
    fn accept_c(&mut self,req:CRunRequest,observer:Option<CheckObserver>)->Result<u64>{
        use c_run_request::Source;
        if req.request_id.is_empty() || req.request_id.len()>96 || !req.request_id.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_')){
            return Err(error("C_REQUEST_ID: missing or invalid submission identity"))
        }
        if req.result_wait_ms>300_000 || !matches!(req.until.as_str(),""|"done"|"armed"){
            return Err(error("c_run expects until=done or armed and result_wait_ms in 0..300000"))
        }
        if req.tid.is_some_and(|t|t<=0){return Err(error("tid must be a positive Linux thread ID"))}
        let hash=fingerprint(&req);
        if let Some((id,old))=self.c.requests.get(&req.request_id){
            if hash!=*old {return Err(error("C_REQUEST_MISMATCH: request_id already used for a different submission"))}
            return Ok(*id)
        }
        if self.c.requests.len()>=65536{return Err(error("C_REQUEST_LIMIT: this session's submission ledger is full"))}
        if let Some(reason)=&self.c.quarantined {return Err(error(reason.clone()))}
        if self.calling.load(Ordering::Acquire){return Err(error("C_TARGET_BUSY: a native call is outstanding"))}
        if let Some(t)=self.c.tasks.values().find(|t|t.role==Some(Role::Exclusive)||t.phase=="recovering"){return Err(busy(t.id))}
        if self.c.tasks.values().filter(|t|t.checking.is_some()).count()>=CHECKS{
            return Err(error("C_CHECK_BUSY: compiler capacity reached"))
        }
        if let Some(Target::Live(live))=&self.target && live.cleanup_deadline().is_some(){
            return Err(error("C_TARGET_BUSY: hardware or thread recovery in progress"))
        }
        let source=req.source.ok_or("provide exactly one of src, client or server")?;
        let file=match &source{
            Source::Server(path)=>Some(format!("server:{path}")),
            Source::Src(src)=>{
                if src.len()>MAX_SOURCE_BYTES{return Err(error("C source exceeds 64 KiB"))}
                req.client_file.map(|p|format!("client:{p}"))
            }
        };
        if file.as_ref().is_some_and(|p|p.len()>4096){return Err(error("file path too long"))}
        let tid=req.tid;
        let identity=tid.map(|t|self.target_mut()?.inspect_checked_identity(t)).transpose()?;
        let id=self.c.next+1;
        let (tx,rx)=oneshot::channel();
        let cancel=Arc::new(AtomicBool::new(false));
        let flag=cancel.clone();
        let wake=self.wake.clone();
        let input=prepare::Input{source:self.target.as_ref().map(Target::type_source),
            namespace:self.c_types.clone(),defs:self.c.defs.clone(),frames:self.c.frames.clone()};
        let armed=req.until=="armed";
        let since=Instant::now();
        static LIMIT:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(8);
        let slot=LIMIT.try_acquire().map_err(|_|error("C_CHECK_BUSY: compiler capacity reached"))?;
        thread::Builder::new().name("aidbg-c-compile".into()).stack_size(8*1024*1024).spawn(move||{
            let _slot=slot;
            let mut audit_src=String::new();
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||->Result<Compiled>{
                if flag.load(Ordering::Acquire){return Err(error("C_CANCELLED"))}
                let text=match source {
                    Source::Server(path)=>script_source::read(std::path::Path::new(&path))
                        .map_err(|e|error(format!("cannot read server source {path:?}: {e}")))?,
                    Source::Src(s)=>s,
                };
                if observer.is_some(){audit_src=text.clone()}
                input.compile(text,tid,armed,&flag)
            })).unwrap_or_else(|_|Err(error("C_COMPILE: compiler worker failed")));
            if let Some(observe)=observer{
                let info=match &result{Ok(_)=>json!({"compiled":true}),Err(e)=>json!({"compiled":false,"error":e.to_string()})};
                observe(ScriptAudit{id,src:audit_src,result_json:info.to_string().into_bytes()});
            }
            let _=tx.send(result);
            wake.notify();
        })?;
        self.c.next=id;
        self.c.requests.insert(req.request_id.clone(),(id,hash));
        let mut task=Task{
            id,request_id:req.request_id,tid,identity,stamp:Stamp::current(self),revision:self.c.revision,attempt:self.c.admission(),
            role:None,phase:"accepted",since,work_until:since+TASK_LIMIT,waiting_since:None,cancel,timing:None,checking:Some(rx),file,audit:audit::current_call(),failure:None,
            retry:None,recovery:None,text:String::new(),plan:None,reader:None,window:None,vm:None,jobs:Default::default(),native:None,
            output:Default::default(),journal:Default::default(),scope:Default::default(),round:0,published:vec![],
            dispatched:0,completed:0,unknown:false,bind_us:0,map_us:0,compile_us:0,rc:None,finished:false,
        };
        task.phase("compiling");
        self.cancel_flags.lock().unwrap().insert(id,task.cancel.clone());
        self.c.tasks.insert(id,task);
        Ok(id)
    }
    pub(super) fn clear_c(&mut self)->Result<Value>{
        self.require_idle_call()?;
        if let Some(Target::Live(t))=&self.target && t.cleanup_deadline().is_some(){return Err(error("C_TARGET_BUSY: cleanup pending"))}
        storage::clear(self)?;
        let removed=self.c.defs.clear();
        self.c.frames.clear();
        self.c.revision+=1;
        self.c.epoch+=1;
        Ok(json!({"removed":removed,"generation":self.c.epoch}))
    }
    pub(super) fn continue_armed(&mut self)->Result<Value>{
        let startup=self.c.tasks.values().find_map(|t|t.scope.startup())
            .ok_or("C_TARGET_BUSY: only an armed wait on the original startup stop permits continue")?;
        self.target_mut()?.live()?.continue_initial(startup)?;
        Ok(json!({"status":"completed"}))
    }
}
