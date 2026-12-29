//! Debugger blocks use the same lexical cleanup edges as ordinary C objects.
//! Expanding a helper may require a frame, but returning from the helper
//! never releases the caller's stop.
use super::*;
use crate::{BreakKind,Control,Info,Location,PauseScope,Site,Window};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Lifetime { Object(usize), Capture, Query(u64,Value), Hit, Entry, Timer, Single, Group, Member, Iterator, Frame, Event(Info,Value) }
impl Lifetime {
    pub(super) fn cleanup(self)->Action {
        match self {
            Self::Object(id)=>Action::Leave(id),
            Self::Capture|Self::Query(..)|Self::Event(..)=>Action::DropCapture,
            Self::Iterator=>Action::Control(Control::EndIter),
            Self::Frame=>Action::Control(Control::Unframe),
            Self::Member=>Action::Control(Control::Unselect),
            _=>Action::Control(Control::Leave),
        }
    }
}

fn bad(n:&Node,msg:&str)->Error { Error::new("C_CONTROL",n.pos,msg) }
fn literal(t:&frontend::Tree,n:&Node,usage:&str)->Result<String> {
    let text=n.kids.get(1).and_then(|&arg|module::literal(t,arg)).and_then(|v|std::str::from_utf8(v).ok())
        .filter(|s|!s.is_empty() && s.len()<=1024 && !s.contains('\0'));
    Ok(text.ok_or_else(||bad(n,usage))?.to_owned())
}
fn check_tid(t:&frontend::Tree,id:Id)->Result<Option<i32>> {
    module::constant(t,id).map(|v|i32::try_from(v).ok().filter(|v|*v>0)
        .ok_or_else(||Error::new("C_PAUSE_SCOPE",t[id].pos,"Expected a positive Linux TID of the attached process."))).transpose()
}

struct Arm<'a> { site:Site, operands:&'a [Id], statement:Id }

// Use the <aidbg.h> record offsets already resolved by Aro. Request just
// the registers for f.index/pc/sp loops. A copy or address escape requires
// all fields since the caller can inspect them through another expression.
fn frame_fields(tree:&frontend::Tree,body:Id,key:u32)->Control{
    let mut names=false;
    let mut todo=vec![body];
    while let Some(id)=todo.pop(){
        if id==0{continue}
        let n=&tree[id];
        if n.tag()=="member_access_expr" && tree[n.child()].tag()=="decl_ref_expr" && tree[n.child()].key==key {
            match n.value/8{
                0|8|16=>continue,
                24|280=>{names=true;continue}
                _=>return Control::Frames{names:true,source:true},
            }
        }
        if n.tag()=="decl_ref_expr" && n.key==key{return Control::Frames{names:true,source:true}}
        todo.extend_from_slice(&n.kids);
    }
    Control::Frames{names,source:false}
}

fn arm<'a>(t:&frontend::Tree,n:&'a Node)->Result<Arm<'a>> {
    let (body,kids)=n.kids.split_last().ok_or_else(||bad(n,crate::PROBE_HELP))?;
    let mut operands=if n.tag()=="bp_single"{&kids[..kids.len()-1]}else{kids};
    let site=match n.detail.as_str(){
        "aidbg_watchpoint"=>Site::Watch,
        "target_signal"=>Site::Signal,
        "aidbg_catch_syscall"=>Site::Syscall,
        op=>{
            let kind=match op{
                "aidbg_breakpoint"=>BreakKind::Hardware,
                "software"=>BreakKind::Software,
                "aidbg_return"=>BreakKind::Return,
                _=>return Err(bad(n,crate::PROBE_HELP)),
            };
            let [loc,tids @ ..]=operands else{return Err(bad(n,crate::PROBE_HELP))};
            let mut known=std::collections::BTreeSet::new();
            for &id in tids {
                if let Some(tid)=check_tid(t,id)? && !known.insert(tid){
                    return Err(bad(&t[id],"List each thread once in tid(...)."))
                }
            }
            let location=if let Some(bytes)=module::literal(t,*loc){
                let name=std::str::from_utf8(bytes).ok().map(str::trim)
                    .filter(|s|!s.is_empty() && s.len()<=1024 && !s.contains('\0'))
                    .ok_or_else(||bad(n,"Expected a nonempty UTF-8 location of at most 1024 bytes."))?;
                operands=tids;
                Location::Name(name.to_owned())
            }else if t[*loc].ty.byte_pointer(){Location::StringPointer}
            else{Location::Address};
            Site::Break{kind,location,tids:tids.len()}
        }
    };
    if operands.len()!=site.operands(){return Err(bad(n,crate::PROBE_HELP))}
    Ok(Arm{site,operands,statement:*body})
}

impl Lower<'_, '_> {
    pub(super) fn scope(&self)->Option<Lifetime> {
        self.active.iter().rev().copied().find(|k|!matches!(k,Lifetime::Object(_)|Lifetime::Capture|Lifetime::Query(..)|Lifetime::Iterator|Lifetime::Frame|Lifetime::Event(..)))
    }
    pub(super) fn in_group(&self)->bool { matches!(self.scope(),Some(Lifetime::Group|Lifetime::Member)) }
    fn standalone(&self)->bool {
        self.scope().is_none() && self.nesting.first()!=self.program.unit.main.map(|id|(self.program.unit.id,id)).as_ref()
    }
    pub(super) fn frame_required(&self,n:&Node)->Result<()> {
        match self.scope() {
            Some(Lifetime::Group)=>Err(Error::new("C_PAUSE_MEMBER",n.pos,"Choose a paused member first: aidbg_thread(tid) { aidbg_bt(4); }")),
            Some(Lifetime::Timer)|None if !self.standalone()=>Err(Error::new("C_LOCAL_SCOPE",n.pos,"Read this inside aidbg_breakpoint or aidbg_pause(one(tid), 50) { ... }.")),
            _=>Ok(())
        }
    }
    fn capture(&mut self,n:&Node)->Result<Value> {
        self.frame_required(n)?;
        if !(1..=65536).contains(&n.ty.size) {
            return Err(Error::new("C_LOCAL_TYPE",n.pos,"A frame value needs a known size of 1 to 65536 bytes."));
        }
        let op=Control::Capture{name:n.name().into(),key:n.value,size:n.ty.size};
        self.effect(Action::Control(op),n.pos,&[])
    }
    pub(super) fn query_capture(&mut self,n:&Node)->Result<Place> {
        // Reuse a snapshot only if it is still live on this control-flow path.
        for lifetime in self.active.iter().rev() {
            if let Lifetime::Query(key,ptr)=lifetime && *key==n.value {
                return Ok(Place::Memory(Address::new(*ptr)))
            }
        }
        let ptr=self.capture(n)?;
        self.active.push(Lifetime::Query(n.value,ptr));
        Ok(Place::Memory(Address::new(ptr)))
    }
    pub(super) fn local(&mut self,n:&Node)->Result<()> {
        let ptr=self.capture(n)?;
        self.active.push(Lifetime::Capture);
        self.frame.bindings.insert(n.key,Place::Memory(Address::new(ptr)));
        Ok(())
    }
    fn query(&mut self,n:&Node,query:&str)->Result<Value>{
        use crate::gdb::{Command,commands};
        let mark=self.mark();
        let unit=self.frame.unit.clone();
        let mut operands=n.kids[2..].iter();
        let mut next=|tag:&str|operands.next().copied()
            .filter(|&id|unit.tree[id].tag()==tag && !unit.tree[id].kids.is_empty())
            .ok_or_else(||bad(n,"Use aidbg_gdb directly with a string literal."));
        for op in commands(query,n.pos)? {
            match op {
                Command::Print{format,..}=>self.print_value(next("gdb_value")?,format,n.pos)?,
                Command::Examine{count,width,format,..}=>self.examine(next("gdb_value")?,count,width,format,n.pos)?,
                Command::Printf(_)=>{
                    let args=&unit.tree[next("gdb_printf")?];
                    self.library(n,"printf",&args.kids,false)?;
                }
                Command::Frame(index)=>{
                    self.frame_required(n)?;
                    // Finish outstanding snapshots before changing frames. The
                    // outer C scope (including its explicit locals) survives.
                    self.restore(mark,n.pos)?;
                    if self.active.contains(&Lifetime::Frame){return Err(bad(n,"Leave aidbg_frame before using frame N."))}
                    if index!=0 {
                        let id=self.imm(u64::from(index));
                        self.effect(Action::Control(Control::Frame(None)),n.pos,&[id])?;
                        self.active.push(Lifetime::Frame);
                    }
                }
                Command::Control(op)=>{
                    if !matches!(op,Control::Gdb(_)|Control::ShowThreads|Control::ShowSignals(_)){self.frame_required(n)?}
                    self.effect(Action::Control(op),n.pos,&[])?;
                }
            }
        }
        if operands.next().is_some(){return Err(bad(n,"aidbg_gdb takes one string literal."))}
        self.restore(mark,n.pos)?;
        Ok(self.imm(0))
    }
    pub(super) fn control_call(&mut self,n:&Node,name:&str)->Result<Option<Value>> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let int=n.ty.signed() && n.ty.size==4;
        let (op,arg)=match (name,n.kids.as_slice()){
            ("aidbg_tid",[_]) if int=>(Control::Tid,None),
            ("aidbg_arg",[_,index]) if n.ty.ptr() && t[*index].ty.integer()=>{
                if !self.standalone() && (self.scope()!=Some(Lifetime::Entry) || self.active.contains(&Lifetime::Frame)){
                    return Err(bad(n,"Use aidbg_arg(0) in an aidbg_breakpoint at function entry. For a named parameter use target_local name;"))
                }
                (Control::Arg,Some(*index))
            }
            ("aidbg_reg",[_,_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>
                (Control::Reg(literal(t,n,"Use a literal register name, e.g. aidbg_reg(\"pc\").")?),None),
            ("aidbg_gdb",[_,_,..]) if int=>{
                let query=literal(t,n,"Use a literal query, e.g. aidbg_gdb(\"ptype /o Packet\").")?;
                return self.query(n,&query).map(Some)
            }
            ("aidbg_monotonic_ms",[_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>
                return self.effect(Action::Control(Control::Monotonic),n.pos,&[]).map(Some),
            ("aidbg_sleep_ms",[_,ms]) if int && t[*ms].ty.kind==Kind::Unsigned && t[*ms].ty.size==4=>
                return self.delay(n,*ms,1_000_000).map(Some),
            ("aidbg_sleep_ms"|"aidbg_monotonic_ms",_)=>return Err(bad(n,"Include <aidbg.h> and use aidbg_monotonic_ms() or aidbg_sleep_ms(10).")),
            ("aidbg_watch_info"|"aidbg_siginfo"|"aidbg_syscall_info",[_]) if n.ty.ptr()=>{
                let (kind,entry)=match name {
                    "aidbg_watch_info"=>(Info::Watch,"aidbg_watchpoint(&object, sizeof object, AIDBG_WRITE)"),
                    "aidbg_siginfo"=>(Info::Signal,"target_signal(SIGUSR1)"),
                    _=>(Info::Syscall,"aidbg_catch_syscall(SYS_read, AIDBG_EXIT)"),
                };
                if n.ty.stride!=kind.size(){return Err(bad(n,"Use the event data types from <aidbg.h>."))}
                if let Some(ptr)=self.active.iter().rev().find_map(|scope|match scope{
                    Lifetime::Event(k,ptr) if *k==kind=>Some(*ptr),_=>None,
                }){return Ok(Some(ptr))}
                if self.standalone(){return Ok(Some(self.imm(0)))}
                return Err(bad(n,&format!("Use {name}() inside {entry} {{ ... }}.")))
            }
            ("aidbg_bt",[_,count]) if int && t[*count].ty.integer()=>{
                if module::constant(t,*count).is_some_and(|x| !(1..=64).contains(&x)) {return Err(bad(n,"Use aidbg_bt(1) through aidbg_bt(64)."))}
                (Control::Backtrace,Some(*count))
            }
            ("aidbg_breakpoint"|"aidbg_listen"|"aidbg_timeout"|"aidbg_hit"|"aidbg_wait"|"aidbg_software_breakpoint"|"aidbg_return"|"aidbg_watchpoint"|"target_signal"|"aidbg_catch_syscall",_)=>return Err(bad(n,crate::PROBE_HELP)),
            ("aidbg_frame"|"aidbg_foreach"|"aidbg_frames"|"aidbg_threads"|"aidbg_pause"|"aidbg_thread"|"aidbg_tid"|"aidbg_reg"|"aidbg_bt"|"aidbg_local"|"aidbg_arg"|"aidbg_gdb",_)=>{
                return Err(bad(n,"Use <aidbg.h>. Write aidbg_pause(one(tid), 50) { target_local name; } as a statement."));
            }
            _=>return Ok(None),
        };
        self.frame_required(n)?;
        let args=arg.map(|id|self.expr(id)).transpose()?;
        self.effect(Action::Control(op),n.pos,args.as_slice()).map(Some)
    }

    pub(super) fn pause_stmt(&mut self,n:&Node)->Result<()> {
        let (body,args)=n.kids.split_last().ok_or_else(||bad(n,"Missing debugger block"))?;
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let (op,scope)=if n.tag()=="member" {
            if self.scope()!=Some(Lifetime::Group) && !self.standalone() {
                return Err(bad(n,"Use aidbg_thread(tid) only inside a some or all pause."));
            }
            check_tid(t,args[0])?;
            (Control::Select,Lifetime::Member)
        }else{
            if self.scope().is_some(){return Err(bad(n,"Leave the current stop before pausing again."))}
            let (timeout,tids)=args.split_last().ok_or_else(||bad(n,"Missing pause timeout"))?;
            if module::constant(t,*timeout).is_some_and(|x| !(1..=750).contains(&x)) {
                return Err(Error::new("C_PAUSE_SCOPE",n.pos,"Choose a timeout of 1 to 750 ms for the entire pause."));
            }
            let mut known=std::collections::BTreeSet::new();
            for &arg in tids {
                if let Some(tid)=check_tid(t,arg)? && !known.insert(tid){
                    return Err(Error::new("C_PAUSE_SCOPE",n.pos,format!("Repeated TID {tid} in some(). List each thread once.")));
                }
            }
            let mode=match n.tag(){"pause_one"=>PauseScope::One,"pause_some"=>PauseScope::Some,_=>PauseScope::All};
            (Control::Pause(mode),if mode==PauseScope::One {Lifetime::Single}else{Lifetime::Group})
        };
        let args=args.iter().map(|&id|self.expr(id)).collect::<Result<Vec<_>>>()?;
        let mark=self.mark();
        self.effect(Action::Control(op),n.pos,&args)?;
        self.active.push(scope);
        self.statement(*body)?;
        self.restore(mark,n.pos)
    }

    pub(super) fn observe_stmt(&mut self,id:Id)->Result<()> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let n=&t[id];
        if self.scope().is_some(){return Err(bad(n,"Leave this stop before waiting again."))}
        // Evaluate every operand once in lexical order. The VM receives the
        // window first, then each site's location and optional TIDs.
        let mut args=vec![self.imm(0)];
        let mut sites=vec![];
        let mut names=std::collections::BTreeSet::new();
        let mut timer=None;
        let once=n.detail=="once";
        let mut window=Window::Default{once};
        let single=n.tag()=="bp_single";
        let arms=if single{std::slice::from_ref(&id)}else{&n.kids};
        for &arm_id in arms {
            let entry=&t[arm_id];
            if entry.tag()=="bp_timeout" {
                let [ns,body]=entry.kids[..] else{return Err(bad(entry,crate::PROBE_HELP))};
                let signed=t[ns].ty.signed();
                if module::constant(t,ns).is_some_and(|x|x==0 || signed && (x as i64)<0) {
                    return Err(bad(&t[ns],"Use a positive duration, e.g. aidbg_timeout(2s) { break; }."))
                }
                let value=self.expr(ns)?;
                args[0]=if signed {
                    let positive=self.b.ins().icmp_imm_s(IntCC::SignedGreaterThan,value,0);
                    let zero=self.imm(0);
                    self.b.ins().select(positive,value,zero)
                }else{value};
                window=Window::Timeout{once};
                timer=Some(body);
                continue
            }
            let site=arm(t,entry)?;
            if let Site::Break{location:Location::Name(name),kind,..}=&site.site
                && !names.insert((name.clone(),*kind==BreakKind::Return)) {
                return Err(bad(entry,"Use one block per distinct location in aidbg_listen."))
            }
            for &id in site.operands {args.push(self.expr(id)?);}
            sites.push(site);
        }
        if single{
            let ms=n.kids[n.kids.len()-2];
            if module::constant(t,ms).is_some_and(|x|!(1..=10000).contains(&x)){
                return Err(bad(&t[ms],"Use 1 to 10000 ms for this event, or aidbg_listen with aidbg_timeout(2s)."));
            }
            args[0]=self.expr(ms)?;
            window=Window::Milliseconds;
        }
        if sites.is_empty(){return Err(bad(n,crate::PROBE_HELP))}
        if sites.len()>16{return Err(bad(n,"Use at most 16 entries per listener. Hardware capacity also depends on the target."))}
        let yes=self.b.create_block();
        let end=self.b.create_block();
        let ready=self.effect(Action::Control(Control::Wait{sites:sites.iter().map(|a|a.site.clone()).collect(),window}),n.pos,&args)?;
        self.branch(ready,yes,end);
        self.switch(yes);
        let outer=self.mark();
        self.active.push(Lifetime::Hit);
        let mark=self.mark();
        let close=self.b.create_block();
        let step=if once{close}else{self.b.create_block()};
        self.frame.loops.push((close,Some(step),mark.0));
        // A delivered hit belongs to exactly one entry in this fixed group.
        // The final (or only) entry needs no additional trip through the VM.
        for (i,site) in sites.iter().enumerate() {
            let next=if i+1<sites.len() || timer.is_some(){
                let hit=self.effect(Action::Control(Control::Hit(i as u32)),t[site.statement].pos,&[])?;
                let handle=self.b.create_block();
                let other=self.b.create_block();
                self.branch(hit,handle,other);
                self.switch(handle);
                Some(other)
            }else{None};
            self.active[outer.0]=match site.site {
                Site::Break{kind:BreakKind::Hardware|BreakKind::Software,..}=>Lifetime::Entry,
                _=>Lifetime::Hit,
            };
            if let Some(info)=site.site.info(){
                let ptr=self.effect(Action::Control(Control::Item(info)),n.pos,&[])?;
                self.active.push(Lifetime::Event(info,ptr));
            }
            self.statement(site.statement)?;
            self.restore(mark,n.pos)?;
            self.jump(step);
            if let Some(block)=next {self.switch(block);}
        }
        if let Some(body)=timer {
            self.active[outer.0]=Lifetime::Timer;
            self.statement(body)?;
            self.restore(mark,n.pos)?;
            self.jump(step);
        }
        self.frame.loops.pop();
        if !once {
            self.switch(step);
            let again=self.effect(Action::Control(Control::Next),n.pos,&[])?;
            self.branch(again,yes,end);
        }
        self.switch(close);
        self.restore(outer,n.pos)?;
        self.jump(end);
        self.switch(end);
        Ok(())
    }
}

impl Lower<'_, '_> {
    pub(super) fn frame_stmt(&mut self,n:&Node)->Result<()>{
        self.frame_required(n)?;
        if self.active.contains(&Lifetime::Frame){return Err(bad(n,"Leave the current aidbg_frame before selecting another frame."))}
        let [id,body]=n.kids.as_slice() else{return Err(bad(n,"Use aidbg_frame(1, \"caller\") { ... }."))};
        if module::constant(&self.frame.unit.tree,*id).is_some_and(|n|n>63){return Err(bad(n,"Choose a zero-based frame index in 0..63."))}
        let index=self.expr(*id)?;
        let mark=self.mark();
        let name=(!n.name().is_empty()).then(||n.name().to_owned());
        self.effect(Action::Control(Control::Frame(name)),n.pos,&[index])?;
        self.active.push(Lifetime::Frame);
        self.statement(*body)?;
        self.restore(mark,n.pos)
    }

    pub(super) fn iterator(&mut self,n:&Node)->Result<()>{
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let (op,kind,item,body,args)=match n.kids.as_slice(){
            [item,body] if n.tag()=="iter_threads"=>(Control::Threads,Info::Thread,*item,*body,vec![]),
            [count,item,body] if n.tag()=="iter_frames"=>{
                self.frame_required(n)?;
                if module::constant(t,*count).is_some_and(|x|!(1..=64).contains(&x)){
                    return Err(bad(n,"Use aidbg_frames(1) through aidbg_frames(64)."))
                }
                (frame_fields(t,*body,t[*item].key),Info::Frame,*item,*body,vec![self.expr(*count)?])
            }
            _=>return Err(bad(n,"Use aidbg_foreach(t in aidbg_threads()) { ... }.")),
        };
        let decl=&t[item];
        if decl.ty.size!=kind.size(){return Err(bad(n,"Use the iterator item declarations from <aidbg.h>."))}
        let outer=self.mark();
        let ready=self.effect(Action::Control(op),n.pos,&args)?;
        self.active.push(Lifetime::Iterator);
        let mark=self.mark();
        let yes=self.b.create_block();
        let step=self.b.create_block();
        let end=self.b.create_block();
        self.branch(ready,yes,end);
        self.switch(yes);
        let ptr=self.effect(Action::Control(Control::Item(kind)),n.pos,&[])?;
        self.active.push(Lifetime::Capture);
        self.frame.bindings.insert(decl.key,Place::Memory(Address::new(ptr)));
        self.frame.loops.push((end,Some(step),mark.0));
        self.statement(body)?;
        self.frame.loops.pop();
        self.restore(mark,n.pos)?;
        self.jump(step);
        self.switch(step);
        let again=self.effect(Action::Control(Control::Advance),n.pos,&[])?;
        self.branch(again,yes,end);
        self.switch(end);
        self.restore(outer,n.pos)
    }
}
