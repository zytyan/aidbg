//! Definition and object identities are independent of output pagination and
//! of the addresses chosen by a particular target. Preparation is transactional.
use crate::{Error, Result, Timings, frontend::{Id, Kind, Node, Tree, Ty}};
use std::{collections::{BTreeMap,BTreeSet},sync::{Arc,atomic::{AtomicU64,Ordering}}};

static NEXT_UNIT:AtomicU64=AtomicU64::new(1);
pub(crate) type Key=(u64,usize);

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Abi {
    Void, Int(u8), UInt(u8),
    /// Size of the immediate pointee, or zero for void and incomplete types.
    /// The physical ABI remains one word in either case.
    Pointer(u32),
    Float(u8),
}
impl Abi {
    pub fn name(self)->&'static str {
        match self {
            Self::Void=>"void", Self::Int(1)=>"i8", Self::Int(2)=>"i16", Self::Int(4)=>"i32", Self::Int(_)=>"i64",
            Self::UInt(1)=>"u8", Self::UInt(2)=>"u16", Self::UInt(4)=>"u32", Self::UInt(_)=>"u64",
            Self::Pointer(_)=>"u64", Self::Float(4)=>"f32", Self::Float(_)=>"f64",
        }
    }
    pub(crate) fn of(ty:Ty, pos:u32)->Result<Self> {
        if ty.function_pointer() {return Err(Error::unsupported(pos,"function pointer in a native call"));}
        Self::scalar(ty,pos)
    }
    // The VM may move and compare a code address as data. Keep it out of
    // the ABI and require a named, checked prototype for every native call.
    pub(crate) fn scalar(ty:Ty, pos:u32)->Result<Self> {
        if ty.atomic() {return Err(Error::unsupported(pos,"atomic value"));}
        Ok(match (ty.kind,ty.size as u8) {
            (Kind::Void,_)=>Self::Void,
            (Kind::Pointer,8)=>Self::Pointer(if ty.void_pointer(){0}else{ty.stride}),
            (Kind::Signed,n @ (1|2|4|8))=>Self::Int(n),
            (Kind::Unsigned|Kind::Bool,n @ (1|2|4|8))=>Self::UInt(n),
            (Kind::Float,n @ (4|8))=>Self::Float(n),
            _=>return Err(Error::unsupported(pos,"expected a scalar, pass records by pointer")),
        })
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Function {
    pub name:String,
    pub params:Vec<Abi>,
    pub returns:Abi,
    pub position:u32,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Import {
    pub name:String,
    pub location:Option<(String,u64)>,
    pub size:usize,
    pub ty:String,
    pub position:u32,
    pub write:bool,
    /// Byte stride of a declared array. Zero for scalars and raw pointers.
    pub stride:usize,
    /// The code can reuse a bounded read. The resolver also checks the
    /// target's actual mapping and qualifiers before granting this.
    pub batchable:bool,
    pub volatile:bool,
    pub mixed:bool,
}

impl Import {
    /// Keep the C type incomplete even when the runtime binding supplies a bound.
    pub fn incomplete_array(&self)->bool {
        self.size==0 && self.stride!=0 && self.ty.contains("[]")
    }
}

#[derive(Debug,Clone)]
pub(crate) enum Region {
    Frame(usize),
    Static(Key),
    External(usize),
}
#[derive(Debug,Clone)]
pub(crate) struct Object {
    pub name:String,
    pub region:Region,
    pub size:usize,
    pub constant:bool,
}

#[derive(Debug,Clone)]
struct Definition {
    key:Key,
    name:String,
    ty:String,
    linkage:Linkage,
    align:usize,
    constant:bool,
    initial:Arc<[u8]>,
    position:u32,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum Linkage { Global, File, Private }

#[derive(Debug)]
pub(crate) struct Unit {
    pub id:u64,
    pub tree:Tree,
    pub main:Option<Id>,
    pub functions:BTreeMap<String,Id>,
    pub globals:BTreeMap<String,Id>,
    pub addressed:BTreeSet<u32>,
    pub types:Vec<String>,
    pub prototypes:BTreeMap<String,String>,
    definitions:Vec<Definition>,
}

pub(crate) const RESERVED:&[&str]=&["aidbg_run_in_target","aidbg_breakpoint","aidbg_listen","aidbg_timeout","aidbg_arg","aidbg_pause","aidbg_tid","aidbg_reg","aidbg_thread","aidbg_bt",
    "target_local","aidbg_gdb","aidbg_monotonic_ms","aidbg_sleep_ms",
    "aidbg_foreach","aidbg_frames","aidbg_threads","aidbg_frame","aidbg_watchpoint",
    "target_signal","aidbg_catch_syscall","aidbg_watch_info","aidbg_siginfo","aidbg_syscall_info","aidbg_return",
    "printf","fprintf","puts","fputs","putchar","fflush","stdout","stderr"];
impl Unit {
    pub fn create(tree:Tree,capacity:usize)->Result<Self> {
        let mut u=Self{
            id:NEXT_UNIT.fetch_add(1,Ordering::Relaxed),tree,main:None,functions:BTreeMap::new(),
            globals:BTreeMap::new(),addressed:BTreeSet::new(),types:vec![],prototypes:BTreeMap::new(),definitions:vec![],
        };
        let mut file_scope=BTreeSet::new();
        let t=&u.tree;
        for root in &t.roots {
            let r=&t[*root];
            let id=r.child();
            let n=&t[id];
            if id==0 && !r.text.is_empty() {u.types.push(r.name().trim().to_string());}
            if matches!(n.tag(),"var"|"static_var"|"function") && RESERVED.contains(&n.name()) {
                return Err(Error::new("C_RESERVED",n.pos,format!("{} is a debugger builtin",n.name())));
            }
            match n.tag() {
                "prototype" if n.bits&4==0 && n.name()!="main" && !RESERVED.contains(&n.name()) => {
                    if !r.text.is_empty() {u.prototypes.insert(n.name().into(),r.name().trim().into());}
                }
                "function" => {
                    if n.name()=="main" {u.main=Some(id);}
                    else if n.bits&4==0 {
                        if n.bits&1!=0 {return Err(Error::unsupported(n.pos,"variadic script function"));}
                        u.prototypes.insert(n.name().into(),format!("{};",n.detail));
                    }
                    u.functions.insert(n.name().into(),id);
                }
                "static_var"|"var"|"extern_var" => {
                    file_scope.insert(id);
                    if n.tag()=="extern_var" && n.child()!=0 && t[n.child()].tag()!="binding" {
                        return Err(Error::unsupported(n.pos,"extern with initializer, remove extern for a script global"));
                    }
                    if let Some(&previous)=u.globals.get(n.name()) {
                        let other=&t[previous];
                        if n.tag()=="extern_var" && t[n.child()].tag()!="binding" {continue;}
                        if other.tag()!="extern_var" || other.child()!=0 {
                            return Err(Error::new("C_GLOBAL_EXISTS",n.pos,format!("conflicting object {}",n.name())));
                        }
                    }
                    u.globals.insert(n.name().into(),id);
                }
                _=>{}
            }
        }
        let mut total=0;
        for (id,n) in t.nodes.iter().enumerate() {
            if matches!(n.tag(),"addr_of_expr"|"decay") {
                let mut child=&t[n.child()];
                while matches!(child.tag(),"member_access_expr"|"array_access_expr"|"decay"|"convert") {child=&t[child.child()];}
                if child.tag()=="decl_ref_expr" {u.addressed.insert(child.key);}
            }
            let linkage=match n.tag() {
                "var" if file_scope.contains(&id)=>Linkage::Global,
                "static_var" if file_scope.contains(&id)=>Linkage::File,
                "static_var"|"implicit_static_var"=>Linkage::Private,
                _=>continue,
            };
            let size=n.ty.size as usize;
            total=reserve(total,size,n.ty.align as usize,capacity,n.pos,"C_STATIC_FULL",n.name())?.1;
            let mut initial=vec![0;size];
            if n.child()!=0 {static_init(t,n.child(),n.ty,&mut initial)?;}
            u.definitions.push(Definition{
                key:(u.id,id),name:n.name().into(),linkage,ty:n.detail.clone(),align:n.ty.align as usize,constant:n.ty.constant(),initial:initial.into(),position:n.pos,
            });
        }
        Ok(u)
    }
    pub fn global_names(&self)->impl Iterator<Item=(&str,u32)> {
        self.definitions.iter().filter(|d|d.linkage!=Linkage::Private).map(|d|(d.name.as_str(),d.position))
    }
}

pub(crate) fn reserve(used:usize,size:usize,align:usize,limit:usize,pos:u32,code:&'static str,name:&str)->Result<(usize,usize)> {
    if size==0 || !align.is_power_of_two() || align>limit {
        return Err(Error::unsupported(pos,format!("{name} has incomplete, variable or unsupported layout ({size} bytes, alignment {align})")));
    }
    let off=used.checked_add(align-1).map(|n| n & !(align-1)).ok_or_else(||Error::limit("layout overflow"))?;
    let end=off.checked_add(size).ok_or_else(||Error::limit("layout overflow"))?;
    if end>limit {
        return Err(Error::new(code,pos,format!("{name} needs {size} bytes, {used} used, {} padding, {end} total, capacity {limit}. Reduce the object or use target-owned storage.",off-used)));
    }
    Ok((off,end))
}

#[test]
fn exact_capacity_and_padding() {
    let slot=|sp,n,a|reserve(sp,n,a,4096,12,"C_STACK_OVERFLOW","local");
    let mut sp=0;
    for i in 0..1024 {
        let (at,end)=slot(sp,4,4).unwrap();
        assert_eq!(at,4*i);
        sp=end;
    }
    assert_eq!(sp,4096);
    assert_eq!(slot(sp,4,4).unwrap_err().code,"C_STACK_OVERFLOW");
    assert_eq!(slot(4092,4,4).unwrap(),(4092,4096));
    let e=slot(4092,8,8).unwrap_err();
    assert_eq!(e.position,12);
    assert!(e.message.contains("4 padding, 4104 total"));
    assert!(slot(usize::MAX-1,4,8).is_err());
    assert!(slot(1,8,3).is_err());
}

pub(crate) fn static_init(t:&Tree,id:Id,ty:Ty,bytes:&mut [u8])->Result<()> {
    let n=&t[id];
    let err=||Error::new("C_INITIALIZER",n.pos,"expected an in-bounds constant initializer");
    match n.tag() {
        "default_init_expr"=>{},
        "string_literal_expr" if ty.kind==Kind::Array && ty.stride==1=>{
            let len=bytes.len().min(n.text.len());
            bytes[..len].copy_from_slice(&n.text[..len]);
        }
        "init" => {
            let mut offset=0;
            for &kid in &n.kids {
                let child=&t[kid];
                if child.tag()=="array_filler_expr" {
                    offset+=ty.stride as usize*child.value as usize;
                    continue;
                }
                if child.tag()=="init_field" {
                    offset=(child.value/8) as usize;
                    if child.bits!=0 {
                        let value=constant(t,child.child()).ok_or_else(err)?;
                        set_bits(bytes,child.value as usize,child.bits as usize,value).ok_or_else(err)?;
                        continue;
                    }
                }
                let width=if ty.kind==Kind::Array {ty.stride} else {child.ty.size} as usize;
                let dest=bytes.get_mut(offset..offset+width).ok_or_else(err)?;
                static_init(t,if child.tag()=="init_field"{child.child()}else{kid},child.ty,dest)?;
                offset+=width;
            }
        }
        _=>{
            let v=constant(t,id).ok_or_else(err)?.to_le_bytes();
            bytes.copy_from_slice(v.get(..bytes.len()).ok_or_else(err)?);
        }
    }
    Ok(())
}

pub(crate) fn set_bits(buf:&mut [u8],bit:usize,width:usize,value:u64)->Option<()> {
    if width>64 || bit.checked_add(width)?>buf.len()*8 {return None;}
    for i in 0..width {
        let byte=&mut buf[(bit+i)/8];
        let mask=1<<((bit+i)%8);
        if value & (1<<i)!=0 { *byte|=mask; } else { *byte&=!mask; }
    }
    Some(())
}

pub(crate) fn constant(t:&Tree,id:Id)->Option<u64> {
    let n=&t[id];
    match n.tag() {
        "constant"=>Some(n.value),
        "convert"=>crate::numeric::cast(constant(t,n.child())?,t[n.child()].ty,n.ty).ok(),
        "default_init_expr"=>Some(0),
        _=>None,
    }
}

#[derive(Debug)]
pub struct Program {
    pub(crate) unit:Arc<Unit>,
    pub(crate) objects:Vec<Object>,
    pub(crate) code:crate::bytecode::Code,
    pub(crate) effects:Vec<crate::bytecode::Effect>,
    pub(crate) dependencies:BTreeMap<String,u64>,
    pub(crate) literals:BTreeMap<Key,Arc<[u8]>>,
    pub imports:Vec<Import>,
    pub functions:Vec<Function>,
    pub stack_bytes:usize,
    pub timings:Timings,
}
impl Program {
    pub fn shareable(&self)->bool {
        self.has_main() && self.unit.definitions.is_empty() && !self.requires_thread()
    }
    pub fn has_main(&self)->bool { self.unit.main.is_some() }
    pub fn id(&self)->u64 { self.unit.id }
    pub fn definitions(&self)->impl Iterator<Item=(&str,u32)> {self.unit.global_names()}
    pub fn instructions(&self)->usize {self.code.instructions.len()}
    pub fn requires_thread(&self)->bool {
        !self.functions.is_empty()
    }
}

/// Where an invocation's addressable C objects live. Target externs are
/// resolved separately and never become writable through a storage grant.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Storage { None, Private, Shared }

#[derive(Clone,Debug)]
struct Slot { def:Definition, offset:usize, initialized:bool }
#[derive(Clone,Debug,Default)]
struct Catalog {
    prelude:String,
    declarations:BTreeSet<String>,
    prototypes:BTreeMap<String,String>,
    helpers:BTreeMap<String,(Arc<Unit>,Id)>,
    slots:BTreeMap<Key,Slot>,
    names:BTreeMap<String,Key>,
    published:BTreeSet<u64>,
    used:usize,
}

#[derive(Clone,Debug,Default)]
pub struct Definitions(Arc<Catalog>);

impl Definitions {
    pub fn bytes(&self)->usize { self.0.used }
    pub fn count(&self)->usize {self.0.slots.len()}
    pub(crate) fn prelude(&self)->&str {&self.0.prelude}
    pub(crate) fn helper(&self,name:&str)->Option<&(Arc<Unit>,Id)> {self.0.helpers.get(name)}
    pub fn same(&self,other:&Self)->bool {Arc::ptr_eq(&self.0,&other.0)}
    pub fn names(&self)->Vec<String> {
        self.0.names.keys().chain(self.0.helpers.keys()).cloned().collect()
    }
    pub fn clear(&mut self)->Vec<String> {
        let names=self.names();
        *self=Self::default();
        names
    }

    fn add_slot(table:&mut Catalog,def:&Definition,cap:usize)->Result<()> {
        if table.slots.contains_key(&def.key) {return Ok(());}
        if def.linkage!=Linkage::Private && table.names.insert(def.name.clone(),def.key).is_some() {
            return Err(Error::new("C_GLOBAL_EXISTS",def.position,format!("{} is already defined. Use extern {} {}; or choose a new name.",def.name,def.ty.trim(),def.name)));
        }
        let (offset,end)=reserve(table.used,def.initial.len(),def.align,cap,def.position,"C_STATIC_FULL",&def.name)?;
        table.used=end;
        table.slots.insert(def.key,Slot{def:def.clone(),offset,initialized:false});
        Ok(())
    }

    /// Prepare a complete replacement without publishing or touching the target.
    pub fn extend(&self,p:&Program,cap:usize)->Result<Self> {
        for f in &p.functions {
            if self.helper(&f.name).is_some() {
                return Err(Error::new("C_PROGRAM_STALE",f.position,format!("script function {} changed or was cleared. Define it again before use.",f.name)));
            }
        }
        for (name,&id) in &p.dependencies {
            if self.helper(name).is_none_or(|(unit,_)|unit.id!=id) {
                return Err(Error::new("C_PROGRAM_STALE",0,format!("script function {name} changed")));
            }
        }
        let unit=&p.unit;
        if self.0.published.contains(&unit.id) {return Ok(self.clone());}
        let mut next=self.clone();
        for d in &unit.definitions {Self::add_slot(Arc::make_mut(&mut next.0),d,cap)?;}
        // A reader's string literals are part of the execution, not the
        // session. Check imports against the new definitions as well, in
        // case an inlined helper references a global defined by this unit.
        let publish_literals=!p.literals.is_empty() && next.storage(p)?==Storage::Shared;
        if p.has_main() && unit.definitions.is_empty() && !publish_literals {return Ok(next)}
        if unit.definitions.is_empty() && !publish_literals
            && unit.types.iter().all(|d|self.0.declarations.contains(d))
            && unit.prototypes.keys().all(|name|self.0.prototypes.contains_key(name))
            && unit.functions.len()==usize::from(p.has_main()) {
            return Ok(next);
        }
        let table=Arc::make_mut(&mut next.0);
        if publish_literals {
            for (&key,initial) in &p.literals {
                Self::add_slot(table,&Definition{key,name:"string literal".into(),ty:"const char[]".into(),initial:initial.clone(),
                    linkage:Linkage::Private,align:1,constant:true,position:0},cap)?;
            }
        }
        for (name,&id) in &unit.functions {
            if p.has_main() || unit.tree[id].bits&4!=0 {continue;}
            if let Some((other,_))=table.helpers.get(name) {
                if other.id==unit.id {continue;}
                return Err(Error::new("C_GLOBAL_EXISTS",unit.tree[id].pos,format!("function {name} is already defined")));
            }
            table.helpers.insert(name.clone(),(unit.clone(),id));
        }
        for d in unit.types.iter().filter(|_|!p.has_main() || !unit.definitions.is_empty()) {
            if table.declarations.insert(d.clone()) {
                table.prelude.push_str(d);
                table.prelude.push('\n');
            }
        }
        for (name,prototype) in unit.prototypes.iter().filter(|_|!p.has_main()) {
            if !table.prototypes.contains_key(name) {
                table.prototypes.insert(name.clone(),prototype.clone());
                table.prelude.push_str(prototype);
                table.prelude.push('\n');
            }
        }
        if table.prelude.len()>4*crate::SOURCE_LIMIT || table.helpers.len()>512 {
            return Err(Error::limit("C declaration environment full"));
        }
        if !unit.definitions.is_empty() || publish_literals || unit.functions.len()>usize::from(p.has_main()) {
            table.published.insert(unit.id);
        }
        Ok(next)
    }
    /// A compatible script export takes precedence over a target symbol.
    pub fn script_object(&self,import:&Import)->Result<bool> {
        self.script_slot(import).map(|v|v.is_some())
    }
    pub fn script_origin(&self,import:&Import)->Result<Option<u64>> {
        self.script_slot(import).map(|v|v.map(|slot|slot.def.key.0))
    }
    fn script_slot(&self,import:&Import)->Result<Option<&Slot>> {
        if import.location.is_some() {return Ok(None);}
        let Some(key)=self.0.names.get(&import.name) else {return Ok(None)};
        let slot=&self.0.slots[key];
        let bytes=slot.def.initial.len();
        let compatible=if import.incomplete_array() {
            // Only complete the outer dimension. Preserve the existing exact
            // checks for the element type, qualifiers and inner dimensions.
            bytes.is_multiple_of(import.stride) &&
                slot.def.ty==import.ty.replacen("[]",&format!("[{}]",bytes/import.stride),1)
        }else{slot.def.ty==import.ty && bytes==import.size};
        if slot.def.linkage!=Linkage::Global || !compatible {
            return Err(Error::new("C_DECLARATION",import.position,format!("incompatible or private script global {}",import.name)));
        }
        Ok(Some(slot))
    }
    /// Choose one address space for the entire invocation, including inlined
    /// helpers. Only calls and persistent state can retain a pointer outside
    /// the VM. Do not let an existing target mapping influence this choice.
    pub fn storage(&self,p:&Program)->Result<Storage> {
        let mut storage=Storage::None;
        for o in &p.objects {
            match o.region {
                Region::External(i) if !self.script_object(&p.imports[i])?=>continue,
                Region::Frame(_)=>{},
                Region::Static(key) if p.literals.contains_key(&key)=>{},
                _=>return Ok(Storage::Shared),
            }
            if p.requires_thread() {return Ok(Storage::Shared)}
            storage=Storage::Private;
        }
        Ok(storage)
    }
}

pub(crate) fn literal(t:&Tree,mut id:Id)->Option<&[u8]> {
    while matches!(t[id].tag(),"decay"|"convert") {id=t[id].child();}
    let n=&t[id];
    if n.tag()!="string_literal_expr" {return None;}
    n.text.strip_suffix(&[0])
}
pub(crate) fn callee(t:&Tree,node:&Node)->Option<Id> {
    let mut id=node.child();
    if t[id].tag()=="function_address" { id=t[id].child(); }
    (t[id].tag()=="decl_ref_expr" && t[id].ty.kind==Kind::Function).then_some(id)
}

impl Definitions {
    pub(crate) fn addresses(&self,p:&Program,bindings:&crate::Bindings)->Result<crate::vm::Layout> {
        use crate::vm::{Bound,PRIVATE_BASE};
        let mut objects=Vec::with_capacity(p.objects.len());
        let mut initialize=BTreeSet::new();
        let mut private=Vec::new();
        let shared=if self.storage(p)?==Storage::Shared {
            let s=bindings.shared.ok_or_else(||Error::new("C_SHARED_UNAVAILABLE",0,"shared C storage was not provisioned"))?;
            if s.capacity<p.stack_bytes || s.capacity<self.0.used {
                return Err(Error::new("C_STACK_OVERFLOW",0,"layout no longer fits the mapped pages"));
            }
            Some(s)
        } else {
            private.resize(p.stack_bytes,0);
            None
        };
        for o in &p.objects {
            let data=match o.region {
                Region::External(i)=>{
                    let import=&p.imports[i];
                    if let Some(slot)=self.script_slot(import)? {
                        if bindings.imports.get(i).is_some_and(Option::is_some) {
                            return Err(Error::new("C_PROGRAM_STALE",import.position,"import changed from target to script object"));
                        }
                        Some(slot)
                    } else {
                        if import.write {
                            return Err(Error::new("C_WRITE_DENIED",import.position,format!("cannot assign to target object {}",o.name)));
                        }
                        let ext=bindings.imports.get(i).copied().flatten().ok_or_else(||Error::new("C_BIND",import.position,format!("unresolved extern {}",o.name)))?;
                        let batch=ext.batch && import.batchable && import.size!=0 && !ext.volatile;
                        objects.push(Bound::remote(ext.address,import.size,import.stride,batch,ext.volatile||import.volatile));
                        continue;
                    }
                }
                Region::Frame(off)=>{
                    let stack=shared.map_or(PRIVATE_BASE,|s|s.stack);
                    let address=stack.checked_add(off as u64).ok_or_else(||Error::limit("stack address overflow"))?;
                    objects.push(Bound::local(address,o.size,false,false));
                    continue;
                }
                Region::Static(key) if shared.is_none()=>{
                    let bytes=p.literals.get(&key).ok_or_else(||Error::internal("missing private literal"))?;
                    if bytes.len()!=o.size {return Err(Error::internal("invalid literal layout"))}
                    if private.len()-p.stack_bytes+bytes.len()>crate::SOURCE_LIMIT {
                        return Err(Error::limit("private string literals exceed 64 KiB"));
                    }
                    objects.push(Bound::local(PRIVATE_BASE+private.len() as u64,o.size,true,true));
                    private.extend_from_slice(bytes);
                    continue;
                }
                Region::Static(key)=>Some(self.0.slots.get(&key).ok_or_else(||Error::new("C_PROGRAM_STALE",0,"static storage cleared"))?),
            };
            if let Some(slot)=data {
                let s=shared.ok_or_else(||Error::internal("missing static storage"))?;
                let address=s.statics.checked_add(slot.offset as u64).ok_or_else(||Error::limit("static address overflow"))?;
                if !slot.initialized { initialize.insert(slot.def.key); }
                objects.push(Bound::local(address,slot.def.initial.len(),true,o.constant || slot.def.constant));
            }
        }
        // A persisted pointer may be the only reference to its pointee in
        // the next unit. Keep the bounds and qualifiers of initialized slots
        // available only to executions granted access to the shared page.
        if let Some(s)=shared {
            for slot in self.0.slots.values().filter(|slot|slot.initialized) {
                let address=s.statics.checked_add(slot.offset as u64).ok_or_else(||Error::limit("static address overflow"))?;
                objects.push(Bound::local(address,slot.def.initial.len(),true,slot.def.constant));
            }
        }
        Ok(crate::vm::Layout{objects,initialize,private})
    }

    pub(crate) fn initialize(&mut self,layout:&crate::vm::Layout,base:u64,mem:&mut impl crate::Memory)->Result<()> {
        if layout.initialize.is_empty() {return Ok(());}
        let slots=&mut Arc::make_mut(&mut self.0).slots;
        for key in &layout.initialize {
            let slot=slots.get_mut(key).ok_or_else(||Error::internal("missing static"))?;
            mem.write_shared(base+slot.offset as u64,&slot.def.initial)?;
            slot.initialized=true;
        }
        Ok(())
    }
}
