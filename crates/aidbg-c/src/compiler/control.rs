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
fn named<'a>(t:&'a frontend::Tree,n:&Node)->Option<&'a str> {
    if n.tag()!="call" {return None}
    module::callee(t,n).map(|i|t[i].name())
}
fn literal(t:&frontend::Tree,n:&Node)->Result<String> {
    let text=n.kids.get(1).and_then(|&arg|module::literal(t,arg)).and_then(|v|std::str::from_utf8(v).ok())
        .filter(|s|!s.is_empty() && s.len()<=1024 && !s.contains('\0'));
    Ok(text.ok_or_else(||bad(n,"Use a nonempty string literal, e.g. aidbg_hit(\"work\")."))?.to_owned())
}
fn check_tid(t:&frontend::Tree,id:Id)->Result<Option<i32>> {
    module::constant(t,id).map(|v|i32::try_from(v).ok().filter(|v|*v>0)
        .ok_or_else(||Error::new("C_PAUSE_SCOPE",t[id].pos,"Expected a positive Linux TID of the attached process."))).transpose()
}

// Use the original typed tree, including constant-false branches. An
// optimizer cannot remove a breakpoint by folding a C expression.
fn collect(env:&Definitions,u:&Unit,id:Id,sites:&mut Vec<String>,visited:&mut std::collections::BTreeSet<module::Key>,budget:&mut usize)->Result<()> {
    if id==0 {return Ok(())}
    if *budget==0 {return Err(Error::limit("wait site traversal is too large"))}
    *budget-=1;
    let t=&u.tree;
    let n=&t[id];
    if matches!(n.tag(),"pause_one"|"pause_some"|"pause_all"|"member") {
        return Err(bad(n,"A wait body already has a stopped thread. Leave it before pausing again."));
    }
    if n.tag()=="bool_and_expr" && named(t,&t[n.kids[0]])==Some("aidbg_hit") && named(t,&t[n.kids[1]])==Some("aidbg_hit")
        && literal(t,&t[n.kids[0]])?!=literal(t,&t[n.kids[1]])? {
        return Err(bad(n,"A single event has one site. Use || or else if for different sites."));
    }
    if let Some(name)=named(t,n) {
        match name {
            "aidbg_wait"=>return Err(bad(n,"Finish this wait before starting another one.")),
            "aidbg_hit"=>{
                let name=literal(t,n)?;
                if !sites.contains(&name) {sites.push(name)}
                return Ok(())
            }
            _=>{
                let helper=u.functions.get(name).map(|&i|(u,i)).or_else(||env.helper(name).map(|(unit,i)|(unit.as_ref(),*i)));
                if let Some((unit,i))=helper && visited.insert((unit.id,i)){
                    if visited.len()>128 {return Err(Error::limit("too many helpers in a wait"))}
                    collect(env,unit,i,sites,visited,budget)?;
                }
            }
        }
    }
    for &k in &n.kids {collect(env,u,k,sites,visited,budget)?;}
    Ok(())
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
            None if !self.standalone()=>Err(Error::new("C_LOCAL_SCOPE",n.pos,"Read this inside an aidbg_wait hit or aidbg_pause(one(tid), 50) { ... }.")),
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
            ("aidbg_wait",_)=>return Err(bad(n,"Use if (aidbg_wait(1000)) { if (aidbg_hit(\"work\")) { ... } } else puts(\"timeout\"); Filter inside the block.")),
            ("aidbg_hit",[_,_]) if int=>{
                if self.scope()!=Some(Lifetime::Hit) && !self.standalone(){return Err(bad(n,"Use aidbg_hit(\"work\") inside if or while (aidbg_wait(ms))."))}
                (Control::Hit(literal(t,n)?),None)
            }
            ("aidbg_tid",[_]) if int=>(Control::Tid,None),
            ("aidbg_reg",[_,_]) if n.ty.kind==Kind::Unsigned && n.ty.size==8=>(Control::Reg(literal(t,n)?),None),
            ("aidbg_bt",[_,count]) if int && t[*count].ty.integer()=>{
                if module::constant(t,*count).is_some_and(|x| !(1..=64).contains(&x)) {return Err(bad(n,"Use aidbg_bt(1) through aidbg_bt(64)."))}
                (Control::Backtrace,Some(*count))
            }
            ("aidbg_pause"|"aidbg_thread"|"aidbg_hit"|"aidbg_tid"|"aidbg_reg"|"aidbg_bt"|"aidbg_local"|"aidbg_arg",_)=>{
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

    pub(super) fn control_scope(&mut self,n:&Node)->Result<bool> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let call=&t[n.child()];
        if named(t,call)!=Some("aidbg_wait"){return Ok(false)}
        if self.scope().is_some(){return Err(bad(call,"Leave this stop before waiting again."))}
        let [_,ms]=call.kids.as_slice() else{return Err(bad(call,"Use aidbg_wait(timeout_ms)."))};
        if !t[*ms].ty.integer() || !call.ty.signed() || call.ty.size!=4 || module::constant(t,*ms).is_some_and(|x|!(1..=10000).contains(&x)){
            return Err(bad(call,"Choose a timeout from 1 to 10000 ms for the whole wait."));
        }
        let mut symbols=Vec::new();
        collect(self.env,&unit,n.kids[1],&mut symbols,&mut Default::default(),&mut 65536)?;
        if symbols.is_empty(){return Err(bad(call,"Put if (aidbg_hit(\"work\")) { ... } inside the wait body."))}
        let repeat=n.tag()=="while_stmt";
        let timeout=self.expr(*ms)?;
        let yes=self.b.create_block();
        let no=self.b.create_block();
        let end=self.b.create_block();
        let ready=self.effect(Action::Control(Control::Wait{symbols,repeat}),call.pos,&[timeout])?;
        self.branch(ready,yes,no);
        self.switch(yes);
        let outer=self.mark();
        self.active.push(Lifetime::Hit);
        if repeat {
            let mark=self.mark();
            let step=self.b.create_block();
            let close=self.b.create_block();
            self.frame.loops.push((close,Some(step),mark.0));
            self.statement(n.kids[1])?;
            self.restore(mark,n.pos)?;
            self.frame.loops.pop();
            self.jump(step);
            self.switch(step);
            let again=self.effect(Action::Control(Control::Next),call.pos,&[])?;
            self.branch(again,yes,no);
            self.switch(close);
        } else {self.statement(n.kids[1])?;}
        self.restore(outer,n.pos)?;
        self.jump(end);
        self.switch(no);
        if let Some(&other)=n.kids.get(2) {self.statement(other)?;self.restore(outer,n.pos)?;}
        self.jump(end);
        self.switch(end);
        Ok(true)
    }
}
