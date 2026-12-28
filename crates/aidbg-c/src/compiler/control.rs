//! Debugger blocks use the same lexical cleanup edges as ordinary C objects.
//! Expanding a helper may require a frame, but returning from the helper
//! never releases the caller's stop.
use super::*;
use crate::{BreakKind,Control,Info,Location,PauseScope,Site};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Lifetime { Object(usize), Capture, Hit, Single, Group, Member, Iterator, Frame, Event(Info,Value) }
impl Lifetime {
    pub(super) fn cleanup(self)->Action {
        match self {
            Self::Object(id)=>Action::Leave(id),
            Self::Capture|Self::Event(..)=>Action::DropCapture,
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
                "aidbg_software_breakpoint"=>BreakKind::Software,
                "aidbg_return"=>BreakKind::Return,
                _=>return Err(bad(n,crate::PROBE_HELP)),
            };
            let [loc]=operands else{return Err(bad(n,crate::PROBE_HELP))};
            let location=if let Some(bytes)=module::literal(t,*loc){
                let name=std::str::from_utf8(bytes).ok().map(str::trim)
                    .filter(|s|!s.is_empty() && s.len()<=1024 && !s.contains('\0'))
                    .ok_or_else(||bad(n,"Expected a nonempty UTF-8 location of at most 1024 bytes."))?;
                operands=&[];
                Location::Name(name.to_owned())
            }else if t[*loc].ty.byte_pointer(){Location::StringPointer}
            else{Location::Address};
            Site::Break{kind,location}
        }
    };
    if operands.len()!=site.operands(){return Err(bad(n,crate::PROBE_HELP))}
    Ok(Arm{site,operands,statement:*body})
}

// The group is a list of entries. Never walk arbitrary C expressions or
// helper bodies to infer which event subscriptions should be installed.
fn group_sites(t:&frontend::Tree,id:Id)->Result<Vec<Arm<'_>>> {
    let body=&t[id];
    let mut sites=Vec::new();
    let mut names=std::collections::BTreeSet::new();
    if body.tag()!="block" {return Err(bad(body,"Expected a block of aidbg_breakpoint entries."))}
    for &k in &body.kids {
        if k==0 || t[k].tag()=="null_stmt" {continue}
        let site=&t[k];
        if site.tag()=="bp_single" {
            return Err(bad(site,"Set the timeout once on aidbg_wait. Inside it write aidbg_breakpoint(\"work\") { ... } without another timeout."));
        }
        if site.tag()!="bp_site" {
            return Err(bad(site,"Use aidbg_wait(1500) { aidbg_breakpoint(\"work\") { ... } }. Put filters inside a breakpoint. Put shared variables before aidbg_wait."));
        }
        let entry=arm(t,site)?;
        if let Site::Break{location:Location::Name(name),kind}=&entry.site
            && !names.insert((name.clone(),*kind==BreakKind::Return)) {
            return Err(bad(site,"Use one block per distinct entry in this wait."))
        }
        sites.push(entry);
    }
    Ok(sites)
}

impl Lower<'_, '_> {
    fn scope(&self)->Option<Lifetime> {
        self.active.iter().rev().copied().find(|k|!matches!(k,Lifetime::Object(_)|Lifetime::Capture|Lifetime::Iterator|Lifetime::Frame|Lifetime::Event(..)))
    }
    pub(super) fn in_group(&self)->bool { matches!(self.scope(),Some(Lifetime::Group|Lifetime::Member)) }
    fn standalone(&self)->bool {
        self.scope().is_none() && self.nesting.first()!=self.program.unit.main.map(|id|(self.program.unit.id,id)).as_ref()
    }
    fn frame_required(&self,n:&Node)->Result<()> {
        match self.scope() {
            Some(Lifetime::Group)=>Err(Error::new("C_PAUSE_MEMBER",n.pos,"Choose a paused member first: aidbg_thread(tid) { aidbg_bt(4); }")),
            None if !self.standalone()=>Err(Error::new("C_LOCAL_SCOPE",n.pos,"Read this inside aidbg_breakpoint or aidbg_pause(one(tid), 50) { ... }.")),
            _=>Ok(())
        }
    }
    pub(super) fn local(&mut self,n:&Node)->Result<()> {
        self.frame_required(n)?;
        if !(1..=65536).contains(&n.ty.size) {
            return Err(Error::new("C_LOCAL_TYPE",n.pos,"A frame value needs a known size of 1 to 65536 bytes."));
        }
        let op=Control::Capture{name:n.name().into(),key:n.value,size:n.ty.size};
        let ptr=self.effect(Action::Control(op),n.pos,&[])?;
        self.active.push(Lifetime::Capture);
        self.frame.bindings.insert(n.key,Place::Memory(Address::new(ptr)));
        Ok(())
    }
    fn query(&mut self,n:&Node,query:&str)->Result<Value>{
        // Give the checker every static command before publishing the
        // group. Print in source order, including the stop-dependent parts.
        let mut ops=vec![];
        for (i,part) in query.split([';','\n']).map(str::trim).filter(|p|!p.is_empty()).enumerate(){
            if i>=16{return Err(bad(n,"Use at most 16 queries per aidbg_gdb call."))}
            let words=part.split_whitespace().collect::<Vec<_>>();
            let op=match words.as_slice(){
                ["info"|"i","threads"]=>Control::ShowThreads,
                ["info"|"i","signal"|"signals"]=>Control::ShowSignals(None),
                ["info"|"i","signal"|"signals",name]=>Control::ShowSignals(Some((*name).into())),
                ["info"|"i",what @ ("args"|"locals")]=>Control::ShowVariables{arguments:*what=="args"},
                ["info"|"i","registers"|"reg"|"r",names @ ..]=>Control::ShowRegisters(names.iter().map(|s|(*s).to_owned()).collect()),
                [cmd @ ("p"|"print"|"p/x"|"print/x"|"p/u"|"print/u"),reg]
                    if reg.starts_with('$') && reg.len()>1 && reg[1..].bytes().all(|b|b.is_ascii_alphanumeric() || b==b'_')=>{
                    let name=reg[1..].to_owned();
                    let hex=cmd.ends_with("/x") || (!cmd.contains('/') && matches!(name.as_str(),"pc"|"sp"|"rip"|"rsp"));
                    Control::PrintRegister{name,hex}
                }
                ["bt"|"backtrace",rest @ ..]=>{
                    let count=match rest{[]=>Some(16),[n]=>n.parse().ok(),_=>None};
                    Control::ShowTrace(count.filter(|v|(1..=64).contains(v)).ok_or_else(||bad(n,"Use aidbg_gdb(\"bt 8\") or aidbg_bt(8) with 1..64 frames."))?)
                }
                _=>{
                    if let Some(Control::Gdb(batch))=ops.last_mut(){
                        batch.push(';');
                        batch.push_str(part);
                        continue
                    }
                    Control::Gdb(part.into())
                }
            };
            if !matches!(op,Control::Gdb(_)|Control::ShowThreads|Control::ShowSignals(_)){self.frame_required(n)?}
            ops.push(op);
        }
        let mut value=None;
        for op in ops{value=Some(self.effect(Action::Control(op),n.pos,&[])?);}
        value.ok_or_else(||bad(n,"Use a nonempty query such as aidbg_gdb(\"ptype Packet\")."))
    }
    pub(super) fn control_call(&mut self,n:&Node,name:&str)->Result<Option<Value>> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let int=n.ty.signed() && n.ty.size==4;
        let (op,arg)=match (name,n.kids.as_slice()){
            ("aidbg_tid",[_]) if int=>(Control::Tid,None),
            ("aidbg_reg",[_,_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>
                (Control::Reg(literal(t,n,"Use a literal register name, e.g. aidbg_reg(\"pc\").")?),None),
            ("aidbg_gdb",[_,_]) if int=>{
                let query=literal(t,n,"Use a literal query, e.g. aidbg_gdb(\"ptype /o Packet\").")?;
                return self.query(n,&query).map(Some)
            }
            ("aidbg_monotonic_ms",[_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>
                return self.effect(Action::Control(Control::Monotonic),n.pos,&[]).map(Some),
            ("aidbg_sleep_ms",[_,ms]) if int && t[*ms].ty.integer()=>{
                if self.scope().is_some(){return Err(bad(n,"Leave the pause or event block before aidbg_sleep_ms(ms)."))}
                if module::constant(t,*ms).is_some_and(|v|v>10000){return Err(bad(n,"Choose 0..10000 ms for aidbg_sleep_ms."))}
                let arg=self.expr(*ms)?;
                return self.effect(Action::Control(Control::Sleep),n.pos,&[arg]).map(Some)
            }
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
            ("aidbg_breakpoint"|"aidbg_wait"|"aidbg_hit"|"aidbg_return"|"aidbg_software_breakpoint"|"aidbg_watchpoint"|"target_signal"|"aidbg_catch_syscall",_)=>return Err(bad(n,crate::PROBE_HELP)),
            ("aidbg_frame"|"aidbg_iter"|"aidbg_frames"|"aidbg_threads"|"aidbg_pause"|"aidbg_thread"|"aidbg_tid"|"aidbg_reg"|"aidbg_bt"|"aidbg_local"|"aidbg_arg"|"aidbg_gdb",_)=>{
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

    pub(super) fn observe_stmt(&mut self,n:&Node)->Result<()> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        if self.scope().is_some(){return Err(bad(n,"Leave this stop before waiting again."))}
        let [..,ms,body]=n.kids.as_slice() else{return Err(bad(n,"Expected a timeout and a breakpoint block."))};
        if !t[*ms].ty.integer() || module::constant(t,*ms).is_some_and(|x|!(1..=10000).contains(&x)){
            return Err(bad(&t[*ms],"Use 1 to 10000 ms for the entire window. Try 1500."));
        }
        let sites=if n.tag()=="bp_single" {
            vec![arm(t,n)?]
        }else{group_sites(t,*body)?};
        if sites.is_empty(){return Err(bad(n,"Write aidbg_breakpoint(\"work\",1500) { ... } for one function."))}
        if sites.len()>16{return Err(bad(n,"Use at most 16 entries per wait. Hardware capacity also depends on the target."))}
        // Evaluate in source order. The wire representation always starts
        // with the timeout, followed by the entry operands in lexical order.
        let mut args=Vec::new();
        let timeout=if n.tag()=="bp_group"{Some(self.expr(*ms)?)}else{None};
        for arm in &sites {for &id in arm.operands {args.push(self.expr(id)?);}}
        args.insert(0,match timeout{Some(v)=>v,None=>self.expr(*ms)?});
        let yes=self.b.create_block();
        let end=self.b.create_block();
        let ready=self.effect(Action::Control(Control::Wait{sites:sites.iter().map(|a|a.site.clone()).collect()}),n.pos,&args)?;
        self.branch(ready,yes,end);
        self.switch(yes);
        let outer=self.mark();
        self.active.push(Lifetime::Hit);
        let mark=self.mark();
        let step=self.b.create_block();
        let close=self.b.create_block();
        self.frame.loops.push((close,Some(step),mark.0));
        // A delivered hit belongs to exactly one entry in this fixed group.
        // The final (or only) entry needs no additional trip through the VM.
        for (i,site) in sites.iter().enumerate() {
            let next=if i+1<sites.len(){
                let hit=self.effect(Action::Control(Control::Hit(i as u32)),t[site.statement].pos,&[])?;
                let handle=self.b.create_block();
                let other=self.b.create_block();
                self.branch(hit,handle,other);
                self.switch(handle);
                Some(other)
            }else{None};
            if let Some(info)=site.site.info(){
                let ptr=self.effect(Action::Control(Control::Item(info)),n.pos,&[])?;
                self.active.push(Lifetime::Event(info,ptr));
            }
            self.statement(site.statement)?;
            self.restore(mark,n.pos)?;
            self.jump(step);
            if let Some(block)=next {self.switch(block);}
        }
        self.frame.loops.pop();
        self.switch(step);
        let again=self.effect(Action::Control(Control::Next),n.pos,&[])?;
        self.branch(again,yes,end);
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
            _=>return Err(bad(n,"Use aidbg_iter(t in aidbg_threads()) { ... }.")),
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
