//! Results are immutable per-script records. No observer owns a cursor on
//! the server. Reading a page, dropping an RPC or polling status consumes none.
use super::*;

const MAX_RECORDS:usize=4096;
const MAX_HISTORY:usize=64;
const MAX_BYTES:usize=8*1024*1024;
const MAX_WAITERS:usize=64;

#[derive(Default)]
pub(super) struct Journal {
    rows:Vec<Value>,
    bytes:usize,
}
impl Journal {
    pub fn seq(&self)->u64 {self.rows.len() as u64}
    pub fn push(&mut self,mut row:Value) {
        row["seq"]=(self.seq()+1).into();
        self.bytes+=row.to_string().len();
        self.rows.push(row);
    }
    pub fn output(&mut self,kind:&str,mut text:&str)->Result<()> {
        while !text.is_empty() {
            if self.rows.len()>=MAX_RECORDS || self.bytes>=4*MAX_OUTPUT {
                return Err(error("C_LIMIT: output record budget exhausted"))
            }
            let end=text.floor_char_boundary(text.len().min(8192));
            self.push(json!({"kind":kind,"text":&text[..end]}));
            text=&text[end..];
        }
        Ok(())
    }
    pub fn event(&mut self,row:Value)->Result<()>{
        if self.rows.len()>=MAX_RECORDS{return Err(error("C_LIMIT: too many observation rounds"))}
        self.push(row);
        Ok(())
    }
    fn page(&self,mut result:Value,after:u64)->Result<Value>{
        if after>self.seq(){return Err(error(format!("C_CURSOR: after={after} exceeds the last sequence {}",self.seq())))}
        let mut end=after as usize;
        let mut bytes=0;
        for row in &self.rows[end..] {
            let size=row.to_string().len();
            if end-after as usize>=128 || bytes!=0 && bytes+size>TEXT_OUTPUT_BATCH{break}
            bytes+=size;
            end+=1;
        }
        result["records"]=Value::Array(self.rows[after as usize..end].to_vec());
        result["next"]=json!(end);
        result["more"]=json!(end<self.rows.len());
        result["dropped"]=json!(0);
        Ok(result)
    }
}

struct Finished {summary:Value, journal:Journal}
#[derive(Default)]
pub(super) struct History {
    results:BTreeMap<u64,Finished>,
    order:VecDeque<u64>,
    bytes:usize,
}
impl History {
    pub fn retain(&mut self,id:u64,summary:Value,journal:Journal) {
        self.order.push_back(id);
        self.bytes+=journal.bytes;
        self.results.insert(id,Finished{summary,journal});
        while self.order.len()>MAX_HISTORY || self.bytes>MAX_BYTES && self.order.len()>1 {
            let first=self.order.pop_front().unwrap();
            self.bytes-=self.results.remove(&first).unwrap().journal.bytes;
        }
    }
    pub fn recent(&self)->impl Iterator<Item=&Value>{
        self.order.iter().rev().take(8).map(|id|&self.results[id].summary)
    }
}
pub(in crate::script::session) enum Until {Done,Armed,Next(u64),Accepted,Cancel}
pub(super) struct Waiter {
    id:u64, until:Until, deadline:Instant, reply:oneshot::Sender<ToolReply>,
}
impl Session {
    fn query(&self,id:u64,until:&Until,expired:bool)->Result<Option<Value>> {
        let (mut summary,journal)=if let Some(t)=self.tasks.get(&id){
            let ready=match *until {
                Until::Accepted=>Some("accepted"),
                Until::Armed if t.scope.waiting()=>Some("armed"),
                _ if t.phase=="call_unknown"=>Some("call_unknown"),
                Until::Cancel=>Some("cancel_requested"),
                Until::Next(n) if n>t.journal.seq()=>return Err(error("C_CURSOR: after exceeds this script's last sequence")),
                Until::Next(n) if n<t.journal.seq()=>Some("records"),
                _ if expired=>Some("wait_timeout"),
                _=>None,
            };
            let Some(status)=ready else{return Ok(None)};
            let mut info=t.summary();
            info["status"]=json!(status);
            (info,&t.journal)
        }else if let Some(row)=self.history.results.get(&id) {
            (row.summary.clone(),&row.journal)
        }else if id!=0 && id<=self.next {
            return Err(error(format!("RESULT_EXPIRED: script {id} has been evicted. Do not resubmit side effects.")))
        }else{return Err(error(format!("unknown script_id {id} in this session. Check status.")))};
        summary["wait_timeout"]=json!(summary["status"]=="wait_timeout");
        let after=if let Until::Next(n)=until{*n}else{0};
        Ok(Some(journal.page(summary,after)?))
    }
    pub fn wait_deadline(&self)->Option<Instant>{self.waiters.iter().map(|w|w.deadline).min()}
}

impl State {
    pub(in crate::script::session) fn observe(&mut self,id:u64,until:Until,ms:u32,reply:oneshot::Sender<ToolReply>) {
        if ms>300_000 {return self.send_observation(reply,Err(error("result_wait_ms must be in 0..300000")))}
        match self.c.query(id,&until,ms==0) {
            Ok(None) if self.c.waiters.len()>=MAX_WAITERS =>
                self.send_observation(reply,Err(error(format!("C_WAIT_BUSY: waiters full. Use script_wait with script_id {id}.")))),
            Ok(None)=>self.c.waiters.push(Waiter{id,until,reply,deadline:Instant::now()+Duration::from_millis(ms.into())}),
            Ok(Some(result))=>self.send_observation(reply,Ok(result)),
            Err(e)=>self.send_observation(reply,Err(e)),
        }
    }
    pub(in crate::script::session) fn notify_waiters(&mut self) {
        if self.c.waiters.is_empty(){return}
        for waiter in std::mem::take(&mut self.c.waiters) {
            if waiter.reply.is_closed(){continue}
            match self.c.query(waiter.id,&waiter.until,Instant::now()>=waiter.deadline){
                Ok(None)=>self.c.waiters.push(waiter),
                Ok(Some(result))=>self.send_observation(waiter.reply,Ok(result)),
                Err(e)=>self.send_observation(waiter.reply,Err(e)),
            }
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn pages_are_repeatable_and_bounded()->Result<()>{
        let mut log=Journal::default();
        log.output("stdout",&"界".repeat(16000))?;
        let first=log.page(json!({}),0)?;
        assert_eq!(first,log.page(json!({}),0)?);
        assert_eq!(first["more"],true);
        let mut after=0;
        let mut buf=String::new();
        loop {
            let page=log.page(json!({}),after)?;
            for row in page["records"].as_array().unwrap(){buf.push_str(row["text"].as_str().unwrap())}
            after=page["next"].as_u64().unwrap();
            if page["more"]==false {break}
        }
        assert_eq!(buf,"界".repeat(16000));
        assert_eq!(log.page(json!({}),after)?["next"],after);
        assert!(log.page(json!({}),after+1).is_err());
        Ok(())
    }
}
