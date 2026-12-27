//! Debugger blocks use the same lexical cleanup edges as ordinary C objects.
//! Expanding a helper may require a frame, but returning from the helper
//! never releases the caller's stop.
use super::*;
use crate::{Control,PauseScope};

#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Lifetime { Object(usize), Capture, Hit, Single, Group, Member }
impl Lifetime {
    pub(super) fn cleanup(self)->Action {
        match self {
            Self::Object(id)=>Action::Leave(id),
            Self::Capture=>Action::DropCapture,
            Self::Member=>Action::Control(Control::Unselect),
            _=>Action::Control(Control::Leave),
        }
    }
}

fn bad(n:&Node,msg:&str)->Error { Error::new("C_CONTROL",n.pos,msg) }
fn literal(t:&frontend::Tree,n:&Node)->Result<String> {
    let text=n.kids.get(1).and_then(|&arg|module::literal(t,arg)).and_then(|v|std::str::from_utf8(v).ok())
        .filter(|s|!s.is_empty() && s.len()<=1024 && !s.contains('\0'));
    Ok(text.ok_or_else(||bad(n,"Use a nonempty register name, e.g. aidbg_reg(\"pc\")."))?.to_owned())
}
fn check_tid(t:&frontend::Tree,id:Id)->Result<Option<i32>> {
    module::constant(t,id).map(|v|i32::try_from(v).ok().filter(|v|*v>0)
        .ok_or_else(||Error::new("C_PAUSE_SCOPE",t[id].pos,"Expected a positive Linux TID of the attached process."))).transpose()
}

struct Site<'a> { name:&'a str, statement:Id }

// The group is a list of entries. Never walk arbitrary C expressions or
// helper bodies to infer which hardware breakpoints should be installed.
fn group_sites(t:&frontend::Tree,id:Id)->Result<Vec<Site<'_>>> {
    let body=&t[id];
    let mut sites=Vec::new();
    let mut names=std::collections::BTreeSet::new();
    if body.tag()!="block" {return Err(bad(body,"Expected a block of aidbg_breakpoint entries."))}
    for &k in &body.kids {
        if k==0 || t[k].tag()=="null_stmt" {continue}
        let site=&t[k];
        if site.tag()=="bp_single" {
            return Err(bad(site,"Set the timeout once on aidbg_wait. Inside it write aidbg_breakpoint(\"work\") { ... } with only the function name."));
        }
        if site.tag()!="bp_site" {
            return Err(bad(site,"Use aidbg_wait(1500) { aidbg_breakpoint(\"work\") { ... } }. Put filters inside a breakpoint. Put shared variables before aidbg_wait."));
        }
        let name=site.name();
        if !names.insert(name){return Err(bad(site,"Use one block per distinct entry in this wait."))}
        sites.push(Site{name,statement:site.child()});
    }
    Ok(sites)
}

impl Lower<'_, '_> {
    fn scope(&self)->Option<Lifetime> {
        self.active.iter().rev().copied().find(|k|!matches!(k,Lifetime::Object(_)|Lifetime::Capture))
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
    pub(super) fn control_call(&mut self,n:&Node,name:&str)->Result<Option<Value>> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let int=n.ty.signed() && n.ty.size==4;
        let (op,arg)=match (name,n.kids.as_slice()){
            ("aidbg_tid",[_]) if int=>(Control::Tid,None),
            ("aidbg_reg",[_,_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>(Control::Reg(literal(t,n)?),None),
            ("aidbg_bt",[_,count]) if int && t[*count].ty.integer()=>{
                if module::constant(t,*count).is_some_and(|x| !(1..=64).contains(&x)) {return Err(bad(n,"Use aidbg_bt(1) through aidbg_bt(64)."))}
                (Control::Backtrace,Some(*count))
            }
            ("aidbg_breakpoint"|"aidbg_wait"|"aidbg_hit",_)=>return Err(bad(n,crate::PROBE_HELP)),
            ("aidbg_pause"|"aidbg_thread"|"aidbg_tid"|"aidbg_reg"|"aidbg_bt"|"aidbg_local"|"aidbg_arg",_)=>{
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
        let [ms,body]=n.kids.as_slice() else{return Err(bad(n,"Expected a timeout and a breakpoint block."))};
        if !t[*ms].ty.integer() || module::constant(t,*ms).is_some_and(|x|!(1..=10000).contains(&x)){
            return Err(bad(&t[*ms],"Use 1 to 10000 ms for the entire window. Try 1500."));
        }
        let sites=if n.tag()=="bp_single" {
            vec![Site{name:n.name(),statement:*body}]
        }else{group_sites(t,*body)?};
        if sites.is_empty(){return Err(bad(n,"Write aidbg_breakpoint(\"work\",1500) { ... } for one function."))}
        let symbols=sites.iter().map(|s|s.name.to_owned()).collect();
        let timeout=self.expr(*ms)?;
        let yes=self.b.create_block();
        let end=self.b.create_block();
        let ready=self.effect(Action::Control(Control::Wait{symbols}),n.pos,&[timeout])?;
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
                let hit=self.effect(Action::Control(Control::Hit(site.name.to_owned())),t[site.statement].pos,&[])?;
                let handle=self.b.create_block();
                let other=self.b.create_block();
                self.branch(hit,handle,other);
                self.switch(handle);
                Some(other)
            }else{None};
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
