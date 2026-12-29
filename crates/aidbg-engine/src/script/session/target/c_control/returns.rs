//! Each return guard belongs to one thread incarnation. Recursive calls
//! share the hardware address but must match the caller SP independently.
use super::*;

const GUARD:u32=u32::MAX;
type Thread=(i32,u64);

#[derive(Clone,Copy)]
struct Invocation {entry:u64,pc:u64,sp:u64}

#[derive(Default,Clone,Copy)]
pub struct ReturnCounts {
    pub entered:u64,
    pub returned:u64,
    pub internal_us:u64,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) requested:BTreeSet<u64>,
    hidden:BTreeSet<u64>,
    execution:BTreeSet<u64>,
    frames:BTreeMap<Thread,Vec<Invocation>>,
    stops:u64,
    counts:ReturnCounts,
}
impl State {
    pub(super) fn internal_time(&mut self,us:u64){self.counts.internal_us+=us;}
    pub(super) fn first(&self)->Option<u64>{self.requested.first().copied()}

    pub(super) fn request(&mut self,entry:u64)->Result<()> {
        if !self.requested.insert(entry){return Err(error("C_SITE_ALIAS: duplicate aidbg_return entry"))}
        Ok(())
    }

    pub(super) fn add_entries(&mut self,physical:&mut Vec<(u64,Kind)>,hardware:&mut Vec<(u64,Kind)>)->Result<()> {
        for &(pc,kind) in physical.iter(){
            if matches!(kind,Kind::Watch{..}) {
                if self.requested.contains(&pc){return Err(error("C_SITE_ALIAS: cannot watch a function entry as data and observe its return"))}
            }else{self.execution.insert(pc);}
        }
        for &entry in &self.requested {
            if self.execution.insert(entry){
                self.hidden.insert(entry);
                physical.push((entry,Kind::Hardware));
                hardware.push((entry,Kind::Hardware));
            }
        }
        Ok(())
    }

    fn guards(&self,key:Thread,filters:&PointThreads)->BTreeSet<u64>{
        self.frames.get(&key).into_iter().flatten().map(|f|f.pc)
            .filter(|pc|!self.execution.contains(pc) ||
                !self.requested.contains(pc) && filters.get(pc).is_some_and(|(kind,tids)|
                    *kind==Kind::Hardware && !tids.contains(&key))).collect()
    }
}

impl Live {
    pub fn c_return_counts(&self,owner:u32)->ReturnCounts{
        self.c_group.as_ref().filter(|g|g.owner==owner).map_or_else(Default::default,|g|g.returns.counts)
    }

    pub(in crate::script::session::target) fn c_return_slots(&self,tid:i32,identity:u64,slots:&mut Vec<(u32,Point)>){
        let key=(tid,identity);
        let Some(g)=&self.c_group else{return};
        for pc in g.returns.guards(key,&g.point_threads){
            slots.push((GUARD,Point{owner:g.owner,kind:Kind::Hardware,native_gdb:false,
                thread:Some(key),temporary:false,active:true,address:pc,hits:0}));
        }
    }

    pub(in crate::script::session::target) fn route_returns(&mut self,tid:i32,identity:u64,events:&mut Vec<Event>){
        let key=(tid,identity);
        let Some(g)=&self.c_group else{return};
        if g.returns.requested.is_empty() || !g.accepts(tid,identity){return}
        let Some(pc)=events.iter().find_map(|e|match e{
            Event::Breakpoint{address,watch:None,..}=>Some(*address),
            _=>None,
        })else{return};
        // Internal entry and guard traps never become public breakpoint IDs.
        events.retain(|e|!matches!(e,Event::Breakpoint{id,address,watch:None,..}
            if *id==GUARD || g.returns.hidden.contains(address)));
        if g.failure.is_some(){return}
        let entry=g.returns.requested.contains(&pc);
        let guard=g.returns.frames.get(&key).is_some_and(|frames|frames.iter().any(|f|f.pc==pc));
        if !entry && !guard{return}
        let observed=self.trace.threads[&tid].observation.1;
        let deadline=observed+Duration::from_millis(40);
        let before=g.returns.guards(key,&g.point_threads);
        let caller=entry.then(||self.c_return_site(tid,deadline));
        let sp=guard.then(||self.step_position(tid).map(|(_,sp)|sp));
        let g=self.c_group.as_mut().unwrap();
        let state=&mut g.returns;
        state.stops+=1;
        if state.stops>4096 || Instant::now()>=deadline {
            g.failure=Some("C_LIMIT: return tracing exceeded 4096 internal stops or 40 ms for one stop");
            return
        }
        let frames=state.frames.entry(key).or_default();
        if let Some(sp)=sp {
            let Ok(sp)=sp else{g.failure=Some("C_RETURN_UNAVAILABLE: caller SP unavailable");return};
            if let Some(i)=frames.iter().rposition(|f|f.pc==pc && f.sp==sp) {
                let entry=frames[i].entry;
                frames.truncate(i);
                state.counts.returned+=1;
                events.push(Event::CReturn{owner:g.owner,tid,entry,address:pc});
            }
        }
        if let Some(caller)=caller{
            state.counts.entered+=1;
            let entry_pc=pc;
            let Ok((pc,sp))=caller else{
                g.failure=Some("C_RETURN_UNAVAILABLE: cannot verify the caller PC and SP at function entry");
                return
            };
            // A second entry with an identical return address and SP
            // supersedes an invocation lost to an unwind or longjmp.
            if let Some(i)=frames.iter().rposition(|f|f.pc==pc && f.sp==sp){frames.truncate(i)}
            if frames.len()>=64{g.failure=Some("C_LIMIT: more than 64 pending returns on one thread");return}
            frames.push(Invocation{entry:entry_pc,pc,sp});
        }
        if frames.is_empty(){state.frames.remove(&key);}
        if state.guards(key,&g.point_threads)!=before{
            let layout:Vec<_>=self.slots(tid).iter().map(|(_,p)|(p.address,p.kind)).collect();
            if self.program(tid).and_then(|_|breakpoint::check_bank(tid,&layout,true)).is_err(){
                let g=self.c_group.as_mut().unwrap();
                g.failure=Some("C_SLOTS: cannot install a verified return guard. Reduce simultaneous hardware points or use aidbg_breakpoint(location, software) for entry.");
                g.returns.frames.remove(&key);
                self.queue_hardware_restore(Some(key));
                let _=self.restore_hardware();
                return
            }
        }
    }
}
