use super::*;

impl Lower<'_, '_> {
    fn memory(&mut self,index:usize,pos:u32)->Result<Place> {
        let ptr=self.effect(Action::Object(index),pos,&[])?;
        Ok(Place::Memory(Address{object:Some(index),..Address::new(ptr)}))
    }

    pub(super) fn object(&mut self,id:Id)->Result<Place> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let n=&t[id];
        let key=(unit.id,id);
        if let Some(&index)=self.objects.get(&key) {return self.memory(index,n.pos);}
        let size=n.ty.size as usize;
        let mut constant=n.ty.constant();
        let mut name=n.name().to_string();
        let region=match n.tag() {
            "extern_var"=>{
                let pos=n.pos;
                let location=if n.child()!=0 {
                    let (module,rva)=t[n.child()].name().rsplit_once("+0x").ok_or_else(||Error::new("C_BIND",pos,"use @module+0xRVA"))?;
                    let offset=u64::from_str_radix(rva,16).map_err(|_|Error::new("C_BIND",pos,"invalid hexadecimal RVA"))?;
                    Some((module.into(),offset))
                } else {None};
                let index=self.program.imports.len();
                self.program.imports.push(Import{name:name.clone(),location,size,ty:n.detail.clone(),position:pos,write:false,
                    stride:if n.ty.kind==Kind::Array{n.ty.stride as usize}else{0},
                    volatile:n.ty.volatile(),mixed:n.ty.mixed(),batchable:false});
                Region::External(index)
            }
            "string_literal_expr"=>{
                name="string literal".into();
                constant=true;
                self.program.literals.insert(key,n.text.clone().into());
                Region::Static(key)
            }
            "static_var"|"implicit_static_var"|"var"=>Region::Static(key),
            _=>return Err(Error::unsupported(n.pos,format!("no storage for {}",n.name()))),
        };
        let index=self.program.objects.len();
        self.program.objects.push(Object{name,region,size,constant});
        self.objects.insert(key,index);
        self.memory(index,n.pos)
    }

    pub(super) fn automatic(&mut self,n:&Node,initial:Option<Value>)->Result<Place> {
        if n.ty.atomic() {return Err(Error::unsupported(n.pos,"_Atomic objects"));}
        let place=if n.ty.aggregate() || n.ty.volatile() || n.tag()=="compound_literal_expr" || self.frame.unit.addressed.contains(&n.key) {
            let size=n.ty.size as usize;
            let (off,end)=module::reserve(self.used,size,n.ty.align as usize,self.capacity,n.pos,"C_STACK_OVERFLOW",n.name())?;
            self.used=end;
            self.program.stack_bytes=self.program.stack_bytes.max(end);
            let index=self.program.objects.len();
            self.program.objects.push(Object{name:n.name().to_owned(),region:Region::Frame(off),size,constant:n.ty.constant()});
            self.active.push(Lifetime::Object(index));
            self.effect(Action::Enter(index),n.pos,&[])?;
            self.memory(index,n.pos)?
        } else {
            Abi::scalar(n.ty,n.pos)?;
            Place::Var(self.b.declare_var(I64))
        };
        if n.tag()!="compound_literal_expr" {self.frame.bindings.insert(n.key,place);}
        if let Some(v)=initial {self.store(place,v,n.ty,n.pos)?;}
        else if n.child()!=0 {self.initialize(place,n.child(),n.ty,n.pos)?;}
        else if let Place::Var(var)=place {
            // Do not let an uninitialized local observe a previous activation.
            let zero=self.imm(0);
            self.b.def_var(var,zero);
        }
        // Const automatic objects need to accept their initializer, including
        // a runtime aggregate copy, then reject writes through cast aliases.
        if n.ty.constant() && let Place::Memory(Address{object:Some(i),..})=place {
            self.effect(Action::Seal(i),n.pos,&[])?;
        }
        Ok(place)
    }

    fn initialize(&mut self,place:Place,id:Id,ty:Ty,pos:u32)->Result<()> {
        if !ty.aggregate() {
            let val=self.expr(id)?;
            return self.store(place,val,ty,pos);
        }
        let Place::Memory(addr)=place else{return Err(Error::internal("missing aggregate storage"));};
        let object=addr.object.ok_or_else(||Error::internal("no automatic object"))?;
        let unit=self.frame.unit.clone();
        let mut buf=vec![0u8;ty.size as usize];
        if module::static_init(&unit.tree,id,ty,&mut buf).is_ok() {
            self.effect(Action::Initialize(object,buf.into()),pos,&[])?;
            return Ok(());
        }
        if unit.tree[id].tag()!="init" {
            self.copy_value(place,id,ty,pos)?;
            return Ok(());
        }
        // Enter has already zeroed padding and all unspecified elements.
        self.aggregate(addr,id,ty)
    }

    pub(super) fn copy_value(&mut self,place:Place,mut id:Id,ty:Ty,pos:u32)->Result<Value> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let Place::Memory(dst)=place else{return Err(Error::internal("record with no storage"))};
        if t[id].tag()=="read" {id=t[id].child();}
        if ty.kind!=Kind::Record || t[id].ty.kind!=Kind::Record || t[id].ty.size!=ty.size ||
            [ty,t[id].ty].iter().any(|t|t.mixed() || t.volatile() || t.atomic()) {
            return Err(Error::unsupported(pos,"record copy needs ordinary objects with the same layout"));
        }
        let to=self.pointer(dst,pos)?;
        let from=if t[id].tag()=="assign_expr" {self.expr(id)?}else{self.address(id,pos)?};
        let size=self.imm(ty.size as u64);
        self.effect(Action::Bulk(Bulk::Move,[None,None]),pos,&[to,from,size])
    }
    fn aggregate(&mut self,addr:Address,id:Id,ty:Ty)->Result<()> {
        let u=self.frame.unit.clone();
        let t=&u.tree;
        let node=&t[id];
        if node.tag()=="default_init_expr" {return Ok(());}
        if node.tag()!="init" {
            if ty.aggregate() {return Err(Error::unsupported(node.pos,"aggregate copy, initialize members explicitly"));}
            let value=self.expr(id)?;
            return self.store(Place::Memory(addr),value,ty,node.pos);
        }
        let mut offset=0;
        for &child in &node.kids {
            let n=&t[child];
            let mut dest=addr;
            match n.tag() {
                "array_filler_expr"=>{offset+=n.value*ty.stride as u64;continue;}
                "init_field"=>{
                    dest=self.member(addr,n)?;
                    self.aggregate(dest,n.child(),n.ty)?;
                }
                _=>{
                    dest.offset=addr.offset.checked_add(u32::try_from(offset).map_err(|_|Error::limit("array initializer offset"))?).ok_or_else(||Error::limit("array initializer overflow"))?;
                    self.aggregate(dest,child,n.ty)?;
                    offset+=ty.stride as u64;
                }
            }
        }
        Ok(())
    }

    pub(super) fn place(&mut self,id:Id)->Result<Place> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let n=&t[id];
        if n.ty.atomic() {return Err(Error::unsupported(n.pos,"_Atomic access"));}
        match n.tag() {
            "decl_ref_expr"=>{
                if let Some(&place)=self.frame.bindings.get(&n.key) {return Ok(place);}
                if matches!(n.name(),"stdout"|"stderr") {
                    return Err(Error::new("C_FORMAT",n.pos,"Pass stdout or stderr directly to fprintf, fputs or fflush. Debugger streams have no target address."));
                }
                if let Some(&i)=unit.globals.get(n.name()) {return self.object(i);}
                Err(Error::new("C_BIND",n.pos,format!("no object declaration for {}",n.name())))
            }
            "string_literal_expr"|"extern_var"=>self.object(id),
            "gdb_local"=>self.query_capture(n),
            "compound_literal_expr"=>self.automatic(n,None),
            "deref_expr"=>{
                let ptr=self.expr(n.child())?;
                Ok(Place::Memory(Address{volatile:n.ty.volatile(),..Address::new(ptr)}))
            }
            "array_access_expr"=>{
                let (p,i)=if t[n.child()].ty.integer(){(n.kids[1],n.child())}else{(n.child(),n.kids[1])};
                let ptr=self.expr(p)?;
                let idx=self.expr(i)?;
                let stride=n.ty.size;
                if stride==0 {return Err(Error::unsupported(n.pos,"indexing incomplete objects"));}
                let ptr=self.effect(Action::Offset{stride,negative:false,signed:t[i].ty.signed()},n.pos,&[ptr,idx])?;
                let volatile=n.ty.volatile() || t[p].ty.pointee_volatile();
                Ok(Place::Memory(Address{volatile,..Address::new(ptr)}))
            }
            "member_access_expr"|"member_access_ptr_expr"=>{
                let base=n.child();
                let a=if n.tag()=="member_access_ptr_expr" {
                    let ptr=self.expr(base)?;
                    Address{volatile:t[base].ty.pointee_volatile(),..Address::new(ptr)}
                } else {
                    let Place::Memory(a)=self.place(base)? else {return Err(Error::unsupported(n.pos,"expected addressable record"));};
                    a
                };
                Ok(Place::Memory(self.member(a,n)?))
            }
            _=>Err(Error::unsupported(n.pos,format!("{} is not an addressable C expression",n.tag()))),
        }
    }

    pub(super) fn member(&self,mut a:Address,n:&Node)->Result<Address> {
        let offset=u32::try_from(n.value/8).map_err(|_|Error::limit("large member offset"))?;
        a.offset=a.offset.checked_add(offset).ok_or_else(||Error::limit("member offset overflow"))?;
        a.shift=(n.value%8) as u8;
        if n.bits>64 || (n.bits==0 && a.shift!=0) {return Err(Error::unsupported(n.pos,"unsupported bit field width"));}
        a.bits=n.bits as u8;
        a.volatile|=n.ty.volatile();
        Ok(a)
    }
    pub(super) fn address(&mut self,id:Id,pos:u32)->Result<Value> {
        let Place::Memory(a)=self.place(id)? else {return Err(Error::internal("addressed scalar missing frame slot"));};
        self.pointer(a,pos)
    }
    fn pointer(&mut self,a:Address,pos:u32)->Result<Value> {
        if a.bits!=0 {return Err(Error::unsupported(pos,"address of bit field"));}
        if a.offset==0 {return Ok(a.ptr);}
        let offset=self.imm(a.offset as u64);
        self.effect(Action::Offset{stride:1,negative:false,signed:false},pos,&[a.ptr,offset])
    }
    fn access(&self,a:Address,ty:Ty,pos:u32)->Result<Access> {
        Abi::scalar(ty,pos)?;
        let bits=if a.bits==0 {8*ty.size as u8} else {a.bits};
        let bytes=(a.shift+bits).div_ceil(8);
        if bytes==0 || bytes>8 {return Err(Error::unsupported(pos,"access width is outside 1-8 bytes"));}
        Ok(Access{offset:a.offset,bytes,bits,shift:a.shift,signed:ty.signed(),volatile:a.volatile||ty.volatile(),repeated:false})
    }
    pub(super) fn load(&mut self,place:Place,ty:Ty,pos:u32)->Result<Value> {
        match place {
            Place::Var(v)=>Ok(self.b.use_var(v)),
            Place::Memory(a)=>self.effect(Action::Load(self.access(a,ty,pos)?),pos,&[a.ptr]),
        }
    }
    pub(super) fn store(&mut self,place:Place,val:Value,ty:Ty,pos:u32)->Result<()> {
        match place {
            Place::Var(v)=>self.b.def_var(v,val),
            Place::Memory(a)=>{
                if let Some(o)=a.object && let Region::External(i)=self.program.objects[o].region {
                    self.program.imports[i].write=true;
                }
                self.effect(Action::Store(self.access(a,ty,pos)?),pos,&[a.ptr,val])?;
            }
        }
        Ok(())
    }
}
