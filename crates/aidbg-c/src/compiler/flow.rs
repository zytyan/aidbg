use super::*;

impl Lower<'_, '_> {
    pub(super) fn mark(&self)->(usize,usize) {(self.active.len(),self.used)}
    fn release(&mut self,base:usize,pos:u32)->Result<()> {
        for index in (base..self.active.len()).rev() {
            let action=self.active[index].cleanup();
            self.effect(action,pos,&[])?;
        }
        Ok(())
    }
    pub(super) fn restore(&mut self,(base,used):(usize,usize),pos:u32)->Result<()> {
        if self.open {self.release(base,pos)?;}
        self.used=used;
        self.active.truncate(base);
        Ok(())
    }
    pub(super) fn switch(&mut self,block:Block) {
        self.b.switch_to_block(block);
        self.open=true;
    }
    pub(super) fn branch(&mut self,value:Value,yes:Block,no:Block) {
        self.b.ins().brif(value,yes,&[],no,&[]);
        self.open=false;
    }
    pub(super) fn jump(&mut self,block:Block) {
        if self.open {
            self.b.ins().jump(block,&[]);
            self.open=false;
        }
    }
    pub(super) fn return_value(&mut self,val:Value,pos:u32)->Result<()> {
        // The outermost Return yields Done(rc) to the owner. Transfer the
        // result before releasing any stop, or a short-lived target can
        // exit between Leave and Done and discard a completed capture.
        // The owner closes all resources on Done, just as on a VM error.
        // An inlined helper still has a live caller, so unwind its frame.
        if self.nesting.len()>1 {self.release(self.frame.base,pos)?;}
        self.b.def_var(self.frame.result,val);
        self.jump(self.frame.exit);
        Ok(())
    }

    fn constant_truth(&self,condition:Id)->Option<bool> {
        let t=&self.frame.unit.tree;
        let c=module::constant(t,condition)?;
        Some(if t[condition].ty.float(){crate::numeric::to_float(c,t[condition].ty)!=0.0}else{c!=0})
    }
    fn if_stmt(&mut self,n:&Node)->Result<()> {
        let other=n.kids.get(2).copied().unwrap_or(0);
        let condition=n.child();
        if let Some(take)=self.constant_truth(condition) {
            return self.statement(if take{n.kids[1]}else{other});
        }
        let c=self.condition(condition)?;
        let yes=self.b.create_block();
        let no=self.b.create_block();
        let end=self.b.create_block();
        self.branch(c,yes,no);
        let mut falls=false;
        for (block,stmt) in [(yes,n.kids[1]),(no,other)] {
            self.switch(block);
            let mark=self.mark();
            self.statement(stmt)?;
            self.restore(mark,n.pos)?;
            falls|=self.open;
            self.jump(end);
        }
        if falls {self.switch(end);}
        Ok(())
    }

    fn loop_stmt(&mut self,n:&Node)->Result<()> {
        let before=self.mark();
        let (condition,increment,body)=match n.tag() {
            "for"=>{
                let at=n.kids.len()-3;
                for &init in &n.kids[..at] {self.statement(init)?;}
                (n.kids[at],n.kids[at+1],n.kids[at+2])
            }
            "forever_stmt"=>(0,0,n.child()),
            _=>(n.child(),0,n.kids[1]),
        };
        if condition!=0 && n.tag()!="do_while_stmt" && self.constant_truth(condition)==Some(false) {
            return self.restore(before,n.pos);
        }
        let test=self.b.create_block();
        let start=self.b.create_block();
        let step=self.b.create_block();
        let end=self.b.create_block();
        self.jump(if n.tag()=="do_while_stmt"{start}else{test});
        self.switch(test);
        if condition==0 {self.jump(start);} else {
            let c=self.condition(condition)?;
            self.branch(c,start,end);
        }
        self.switch(start);
        let mark=self.mark();
        self.frame.loops.push((end,Some(step),mark.0));
        self.statement(body)?;
        self.restore(mark,n.pos)?;
        self.frame.loops.pop();
        self.jump(step);
        self.switch(step);
        self.statement(increment)?;
        self.jump(test);
        self.switch(end);
        self.restore(before,n.pos)
    }

    fn selection(&mut self,n:&Node)->Result<()> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let val=self.expr(n.child())?;
        let body=&t[n.kids[1]];
        if body.tag()!="block" {return Err(Error::unsupported(n.pos,"use a block for switch cases"));}
        let end=self.b.create_block();
        let mut default=end;
        let mut cases=Vec::new();
        for &stmt in &body.kids {
            let mut id=stmt;
            while matches!(t[id].tag(),"case_stmt"|"default_stmt") {
                let block=self.b.create_block();
                cases.push((id,block));
                let item=&t[id];
                if item.tag()=="default_stmt" {default=block;id=item.child();continue;}
                let label=self.expr(item.child())?;
                let cmp=self.b.ins().icmp(IntCC::Equal,val,label);
                let next=self.b.create_block();
                self.branch(cmp,block,next);
                self.switch(next);
                id=item.kids[1];
            }
        }
        self.jump(default);
        let mark=self.mark();
        self.frame.loops.push((end,None,mark.0));
        let mut labels=cases.into_iter().peekable();
        for &stmt in &body.kids {
            let mut id=stmt;
            while labels.peek().is_some_and(|&(k,_)|k==id) {
                let (_,label)=labels.next().unwrap();
                if self.active.len()!=mark.0 {return Err(Error::unsupported(n.pos,"enclose switch case locals in braces"));}
                self.jump(label);
                self.switch(label);
                id= *t[id].kids.last().unwrap();
            }
            self.statement(id)?;
        }
        self.frame.loops.pop();
        self.restore(mark,n.pos)?;
        self.jump(end);
        self.switch(end);
        Ok(())
    }

    pub(super) fn statement(&mut self,id:Id)->Result<()> {
        if id==0 || !self.open {return Ok(());}
        let unit=self.frame.unit.clone();
        let n=&unit.tree[id];
        self.expanded+=1;
        if self.expanded>65_536 {return Err(Error::limit("C program too large"));}
        match n.tag() {
            "bp_group"|"bp_single"=>self.observe_stmt(n)?,
            "iter_threads"|"iter_frames"=>self.iterator(n)?,
            "select_frame"=>self.frame_stmt(n)?,
            "bp_site"=>return Err(Error::new("C_CONTROL",n.pos,"Use aidbg_breakpoint(\"work\",1500) { ... } for a standalone entry.")),
            "pause_one"|"pause_some"|"pause_all"|"member"=>self.pause_stmt(n)?,
            "target_local"=>self.local(n)?,
            "block"=>{
                let mark=self.mark();
                for &stmt in &n.kids {self.statement(stmt)?;}
                self.restore(mark,n.pos)?;
            }
            "var"=>{ self.automatic(n,None)?; }
            "static_var"|"implicit_static_var"|"extern_var"=>{
                let place=self.object(id)?;
                self.frame.bindings.insert(n.key,place);
            }
            "null_stmt"|"prototype"=>{}
            "implicit_return"=>{
                if n.value==0 && n.ty.kind!=Kind::Void && self.nesting.len()>1 {
                    return Err(Error::new("C_RETURN",n.pos,"function can reach the end without returning a value"));
                }
                let val=self.imm(0);
                self.return_value(val,n.pos)?;
            }
            "return_stmt"=>{
                let val=self.expr(n.child())?;
                self.return_value(val,n.pos)?;
            }
            "if_then_stmt"|"if_then_else_stmt"=>self.if_stmt(n)?,
            "for"|"forever_stmt"|"while_stmt"|"do_while_stmt"=>self.loop_stmt(n)?,
            "switch_stmt"=>self.selection(n)?,
            "break_stmt"|"continue_stmt"=>{
                let (target,live)=self.frame.loops.iter().rev().find_map(|&(end,step,base)| {
                    if n.tag()=="break_stmt" {Some((end,base))} else {step.map(|b|(b,base))}
                }).ok_or_else(||Error::unsupported(n.pos,"no enclosing control statement"))?;
                self.release(live,n.pos)?;
                self.jump(target);
            }
            _=>{self.expr(id)?;}
        }
        Ok(())
    }
}
