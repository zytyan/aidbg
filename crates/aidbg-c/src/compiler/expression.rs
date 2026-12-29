use super::*;

impl Lower<'_, '_> {
    fn promote(&mut self,val:Value)->Value {self.b.ins().uextend(I64,val)}
    fn normalize(&mut self,val:Value,ty:Ty,pos:u32)->Result<Value> {
        match ty.kind {
            Kind::Bool=>{
                let b=self.b.ins().icmp_imm_s(IntCC::NotEqual,val,0);
                Ok(self.promote(b))
            }
            Kind::Signed|Kind::Unsigned=>{
                let width=match ty.size {
                    1=>I8,2=>I16,4=>I32,8=>return Ok(val),
                    _=>return Err(Error::unsupported(pos,"integer wider than 64 bits")),
                };
                let narrow=self.b.ins().ireduce(width,val);
                Ok(if ty.signed() {self.b.ins().sextend(I64,narrow)} else {self.promote(narrow)})
            }
            _=>Ok(val),
        }
    }
    fn convert(&mut self,v:Value,from:Ty,to:Ty,pos:u32)->Result<Value> {
        if to.kind==Kind::Void {return Ok(self.imm(0));}
        if to.function_pointer() && !from.function_pointer() && from.kind!=Kind::Pointer && !matches!(from.kind,Kind::Unsigned|Kind::Signed) {
            return Err(Error::unsupported(pos,"expected a code address"));
        }
        if from.kind==to.kind && from.size==to.size {return Ok(v);}
        if from.float() || to.float() {
            return self.effect(Action::Cast(from,to),pos,&[v]);
        }
        self.normalize(v,to,pos)
    }
    pub(super) fn condition(&mut self,id:Id)->Result<Value> {
        let v=self.expr(id)?;
        let n=&self.frame.unit.tree[id];
        let pos=n.pos;
        if n.ty.float() {
            let ty=n.ty;
            let zero=self.imm(0);
            self.effect(Action::Float(Math::Ne,ty),pos,&[v,zero])
        } else {
            let c=self.b.ins().icmp_imm_s(IntCC::NotEqual,v,0);
            Ok(self.promote(c))
        }
    }
    fn conditional(&mut self,n:&Node)->Result<Value> {
        let t=self.frame.unit.clone();
        let cond=n.child();
        let yes=n.tag()=="bool_or_expr";
        let ternary=n.tag()=="cond_expr";
        if let Some(c)=module::constant(&t.tree,cond) {
            let take=if t.tree[cond].ty.float() {crate::numeric::to_float(c,t.tree[cond].ty)!=0.0} else {c!=0};
            if ternary {return self.expr(n.kids[if take{1}else{2}]);}
            if take==yes {return Ok(self.imm(u64::from(yes)));}
            return self.condition(n.kids[1]);
        }
        let value=self.condition(cond)?;
        let left=self.b.create_block();
        let right=self.b.create_block();
        let end=self.b.create_block();
        let var=self.b.declare_var(I64);
        self.branch(value,left,right);
        for (arm,block) in [left,right].into_iter().enumerate() {
            self.switch(block);
            let mark=self.mark();
            let v=if ternary { self.expr(n.kids[arm+1])? }
                else if (arm==0)==yes {self.imm(u64::from(yes))}
                else {self.condition(n.kids[1])?};
            self.b.def_var(var,v);
            self.restore(mark,n.pos)?;
            self.jump(end);
        }
        self.switch(end);
        Ok(self.b.use_var(var))
    }

    fn binary(&mut self,op:Math,a:Value,b:Value,ty:Ty,pos:u32)->Result<Value> {
        use Math::*;
        if ty.float() {return self.effect(Action::Float(op,ty),pos,&[a,b]);}
        let signed=ty.signed();
        let v=match op {
            Add=>self.b.ins().iadd(a,b),
            Sub=>self.b.ins().isub(a,b),
            Mul=>self.b.ins().imul(a,b),
            Div if signed=>self.b.ins().sdiv(a,b), Div=>self.b.ins().udiv(a,b),
            Rem if signed=>self.b.ins().srem(a,b), Rem=>self.b.ins().urem(a,b),
            Shl=>self.b.ins().ishl(a,b),
            Shr if signed=>self.b.ins().sshr(a,b), Shr=>self.b.ins().ushr(a,b),
            And=>self.b.ins().band(a,b),Or=>self.b.ins().bor(a,b),Xor=>self.b.ins().bxor(a,b),
            _=>{
                let cc=match op {
                    Eq=>IntCC::Equal,Ne=>IntCC::NotEqual,
                    Lt if signed=>IntCC::SignedLessThan,Lt=>IntCC::UnsignedLessThan,
                    Le if signed=>IntCC::SignedLessThanOrEqual,Le=>IntCC::UnsignedLessThanOrEqual,
                    Gt if signed=>IntCC::SignedGreaterThan,Gt=>IntCC::UnsignedGreaterThan,
                    Ge if signed=>IntCC::SignedGreaterThanOrEqual,Ge=>IntCC::UnsignedGreaterThanOrEqual,
                    _=>return Err(Error::internal("comparison operator")),
                };
                let flag=self.b.ins().icmp(cc,a,b);
                return Ok(self.promote(flag));
            }
        };
        self.normalize(v,ty,pos)
    }

    fn stored_value(&mut self,place:Place,v:Value,ty:Ty)->Value {
        // The value of an assignment or prefix increment is the converted
        // value stored in the bit-field, without a second (possibly volatile) load.
        if let Place::Memory(a)=place && a.bits!=0 && a.bits<64 {
            let shift=i64::from(64-a.bits);
            let left=self.b.ins().ishl_imm_s(v,shift);
            if ty.signed(){self.b.ins().sshr_imm_s(left,shift)}else{self.b.ins().ushr_imm_s(left,shift)}
        } else {v}
    }

    fn assignment(&mut self,n:&Node)->Result<Value> {
        let mut id=n.child();
        // Aro promotes the operand of ++/--. Its child is the actual lvalue.
        if n.kids.len()==1 {
            while self.frame.unit.tree[id].tag()=="convert" {id=self.frame.unit.tree[id].child();}
        }
        let ty=self.frame.unit.tree[id].ty;
        let place=self.place(id)?;
        let pos=n.pos;
        if ty.aggregate() {return self.copy_value(place,n.kids[1],ty,pos);}
        if n.tag()=="assign_expr" {
            let v=self.expr(n.kids[1])?;
            let v=self.stored_value(place,v,ty);
            self.store(place,v,ty,pos)?;
            return Ok(v);
        }
        let old=self.load(place,ty,pos)?;
        let (rhs,rty,op)=if n.kids.len()>1 {
            let right=n.kids[1];
            let value=self.expr(right)?;
            (value,self.frame.unit.tree[right].ty,Math::parse(n.tag()).ok_or_else(||Error::unsupported(pos,n.tag()))?)
        } else {
            let one=if ty.float() {crate::numeric::float_bits(1.0,ty)} else {1};
            (self.imm(one),ty,if n.tag().contains("_inc_"){Math::Add}else{Math::Sub})
        };
        let v=if ty.ptr() {
            self.effect(Action::Offset{stride:ty.stride,negative:op==Math::Sub,signed:rty.signed()},pos,&[old,rhs])?
        } else {
            // A compound assignment is computed at the promoted width and
            // converted exactly once before storing through the original lvalue.
            // Aro has already converted the RHS to the common type. The
            // width and signedness of a shift are determined by its LHS.
            let mut common=if matches!(op,Math::Shl|Math::Shr) {ty} else {rty};
            if common.integer() && common.size<4 {common.kind=Kind::Signed;common.size=4;}
            let a=self.convert(old,ty,common,pos)?;
            let b=self.convert(rhs,rty,common,pos)?;
            let v=self.binary(op,a,b,common,pos)?;
            self.convert(v,common,ty,pos)?
        };
        let v=self.stored_value(place,v,ty);
        self.store(place,v,ty,pos)?;
        Ok(if n.tag().starts_with("post_") {old} else {v})
    }

    pub(super) fn expr(&mut self,id:Id)->Result<Value> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let n=&t[id];
        let pos=n.pos;
        self.expanded+=1;
        if self.expanded>65536 {return Err(Error::limit("expanded script functions too large"));}
        if n.ty.atomic() {return Err(Error::unsupported(pos,"_Atomic access"));}
        match n.tag() {
            ""|"default_init_expr"=>Ok(self.imm(0)),
            "constant"=>{
                let v=self.imm(n.value);
                self.normalize(v,n.ty,pos)
            }
            "convert"=>{
                let v=self.expr(n.child())?;
                self.convert(v,t[n.child()].ty,n.ty,pos)
            }
            "gdb_register"=>{
                self.frame_required(n)?;
                self.effect(Action::Control(crate::Control::Reg(n.name()[1..].into())),pos,&[])
            }
            "read" if t[n.child()].tag()=="gdb_register"=>self.expr(n.child()),
            "read"=>{
                let place=self.place(n.child())?;
                self.load(place,t[n.child()].ty,pos)
            }
            "addr_of_expr"|"decay"=>self.address(n.child(),pos),
            "decl_ref_expr"|"extern_var"|"gdb_local"|"member_access_ptr_expr"|"member_access_expr"|"array_access_expr"|"deref_expr"=>{
                if n.ty.kind==Kind::Array {return self.address(id,pos);}
                let p=self.place(id)?;
                self.load(p,n.ty,pos)
            }
            "call"|"target_call"=>self.call(n),
            "builtin"=>self.builtin(n),
            "comma_expr"=>{self.expr(n.child())?;self.expr(n.kids[1])}
            "cond_expr"|"bool_or_expr"|"bool_and_expr"=>self.conditional(n),
            "pre_inc_expr"|"post_inc_expr"|"pre_dec_expr"|"post_dec_expr"|"assign_expr"=>self.assignment(n),
            s if s.ends_with("_assign_expr")=>self.assignment(n),
            "bool_not_expr"=>{
                let cond=self.condition(n.child())?;
                let value=self.b.ins().icmp_imm_s(IntCC::Equal,cond,0);
                Ok(self.promote(value))
            }
            "plus_expr"=>self.expr(n.child()),
            "negate_expr"|"bit_not_expr"=>{
                let v=self.expr(n.child())?;
                let v=if n.ty.float() {
                    let sign=self.imm(1<<(n.ty.size*8-1));
                    self.b.ins().bxor(v,sign)
                } else if n.tag()=="negate_expr" {self.b.ins().ineg(v)} else {self.b.ins().bnot(v)};
                self.normalize(v,n.ty,pos)
            }
            tag=>{
                let op=Math::parse(tag).ok_or_else(||Error::unsupported(pos,format!("expression {tag}")))?;
                let (l,r)=(n.child(),n.kids[1]);
                let lhs=self.expr(l)?;
                let rhs=self.expr(r)?;
                let (lt,rt)=(t[l].ty,t[r].ty);
                if n.ty.ptr() && matches!(op,Math::Add|Math::Sub) {
                    let (p,val,idx)=if lt.ptr() {(lhs,rhs,rt)}else{(rhs,lhs,lt)};
                    if n.ty.stride==0 {return Err(Error::unsupported(pos,"pointer step needs a complete type"));}
                    return self.effect(Action::Offset{stride:n.ty.stride,negative:op==Math::Sub,signed:idx.signed()},pos,&[p,val]);
                }
                if op==Math::Sub && lt.ptr() && rt.ptr() {
                    if lt.stride==0 {return Err(Error::unsupported(pos,"pointer subtraction requires complete elements"));}
                    let diff=self.b.ins().isub(lhs,rhs);
                    let step=self.imm(lt.stride as u64);
                    return Ok(self.b.ins().sdiv(diff,step));
                }
                self.binary(op,lhs,rhs,lt,pos)
            }
        }
    }
}
