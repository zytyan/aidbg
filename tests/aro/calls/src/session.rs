// One ptrace owner, one active script. The result receiver does not own the
// execution or control how far the C program runs.
use crate::{shared::Mapping,storage::{Storage,Symbols}};
use aidbg_engine::script::session::{inferior::CallValue,target::{Live,Target,api::{Argument,CallArgs}}};
use aidbg_model::{Bytes,VAddr};
use aro_pipeline::{Callee,Counts,Execution,Program,Result,Shared,Step,Target as Array};
use std::{collections::BTreeSet,sync::{Arc,mpsc},time::Duration};

pub struct Ticket(mpsc::Receiver<(u64,Counts)>);

impl Ticket {
    pub fn wait(&self,timeout:Duration)->std::result::Result<(u64,Counts),mpsc::RecvTimeoutError> {
        self.0.recv_timeout(timeout)
    }
    pub fn take(self)->Result<(u64,Counts)> {
        Ok(self.0.try_recv()?)
    }
}

struct Job {
    tx:mpsc::Sender<(u64,Counts)>,
    program:Arc<Program>,
    vm:Execution,
    frame:u64,
}

struct Pending {
    job:Job,
    callee:Callee,
    pointer:Option<u64>,
}

pub struct Session {
    target:Target,
    array:Array,
    memory:Storage,
    cache:Vec<u8>,
    pending:Option<Pending>,
    failed:bool,
    pub dispatches:usize,
    pub returns:usize,
    pub abandoned:usize,
}

impl Session {
    pub fn new(live:Live, array:Array, symbols:Symbols, mapping:Mapping)->Self {
        let cache=vec![0;array.size];
        Self {target:Target::Live(live),array,memory:Storage::new(mapping,symbols),cache,
              pending:None,failed:false,dispatches:0,returns:0,abandoned:0}
    }

    fn idle(&mut self)->Result<()> {
        if self.failed {return Err("session failed".into());}
        if self.pending() {return Err("C script still running".into());}
        self.target.live()?.require_idle_call()
    }

    pub fn clear_globals(&mut self)->Result<usize> {
        self.idle()?;
        self.memory.clear()
    }

    pub fn submit(&mut self,program:Arc<Program>)->Result<Ticket> {
        self.idle()?;
        let frame=self.memory.push(program.words)?;
        let vm=self.memory.bind(&program).and_then(|bindings|program.start(&self.array,frame,&bindings,true));
        let vm=match vm {
            Ok(vm)=>vm,
            Err(e)=>{self.memory.pop(frame,program.words);return Err(e)}
        };
        let (tx,result)=mpsc::channel();
        self.advance(Job{tx,program,vm,frame},None)?;
        Ok(Ticket(result))
    }

    fn advance(&mut self,mut job:Job,reply:Option<u32>)->Result<()> {
        let step=job.vm.advance(&job.program,&self.array,&mut self.cache,Some(&mut self.memory),reply);
        match step {
            Ok(Step::Done(sum,counts))=>{
                self.memory.pop(job.frame,job.program.words);
                if job.tx.send((sum,counts)).is_err() {self.abandoned+=1;}
            }
            Ok(Step::Call{callee,pointer})=>{
                let args=CallArgs{tid:self.array.pid,address:VAddr(self.memory.symbols.functions[callee as usize]),
                    args:pointer.into_iter().map(|p|Argument{kind:"ptr".into(),bytes:Bytes(p.to_le_bytes().into())}).collect(),
                    returns:"u32".into(),fixed:None,variadic:false};
                if let Err(e)=self.target.inspect_call(args) {
                    self.memory.pop(job.frame,job.program.words);
                    return Err(e);
                }
                self.dispatches+=1;
                self.pending=Some(Pending{job,callee,pointer});
            }
            Err(e)=>{self.memory.pop(job.frame,job.program.words);return Err(e);}
        }
        Ok(())
    }

    pub fn tick(&mut self)->Result<()> {
        if self.failed {return Err("session failed".into());}
        let result=self.poll();
        self.failed=result.is_err();
        result
    }

    fn poll(&mut self)->Result<()> {
        let live=self.target.live()?;
        let events=live.tick(&BTreeSet::new())?;
        if !events.is_empty() {return Err("unexpected stop in fixture".into());}
        let Some(result)=live.call_result.take() else {return Ok(())};
        let CallValue::Raw(bytes)=result? else {return Err("expected scalar return".into())};
        let reply=u32::from_le_bytes(bytes.0.try_into().map_err(|_|"unexpected return width")?);
        let pending=self.pending.take().ok_or("unmatched return")?;
        self.returns+=1;
        // All returns use the same path. Only the script decides whether
        // to call another function, wait, read a variable or return.
        self.advance(pending.job,Some(reply))
    }

    pub fn pending(&self)->bool {self.pending.is_some()}
    pub fn callee(&self)->Option<Callee> {self.pending.as_ref().map(|p|p.callee)}
    pub fn stack_used(&self)->usize {self.memory.used()}
    pub fn static_count(&self)->usize {self.memory.static_count()}
    pub fn page(&self)->usize {self.memory.mapping.page()}
    pub fn offset(&self)->u64 {self.pending.as_ref().unwrap().pointer.unwrap()-self.memory.mapping.remote}

    // Only the synchronous adjust fixture pauses at this test gate.
    pub fn at_gate(&mut self,expected:u32)->Result<()> {
        let pending=self.pending.as_ref().ok_or("call already returned")?;
        let pointer=pending.pointer.ok_or("expected pointer argument")?;
        assert_eq!(self.memory.load(pointer)?,expected);
        let live=self.target.live()?;
        assert!(live.calling());
        assert!(live.require_idle_call().is_err());
        assert!(self.memory.mapping.close(live).is_err());
        assert!(live.close().is_err());
        Ok(())
    }

    pub fn close(&mut self)->Result<()> {
        self.idle()?;
        let live=self.target.live()?;
        self.memory.mapping.close(live)?;
        live.close()
    }

    pub fn drain(&mut self)->Result<()> {
        while self.pending() {
            self.tick()?;
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // A disconnected waiter must not skip the script's own join.
        let drained=self.drain().is_ok();
        let Ok(live)=self.target.live() else {return};
        while live.calling() {
            if live.tick(&BTreeSet::new()).is_err() {return;}
            std::thread::sleep(Duration::from_millis(1));
        }
        if drained && !self.failed && self.memory.mapping.remote!=0 {
            let _=self.memory.mapping.close(live);
            let _=live.close();
        }
    }
}
