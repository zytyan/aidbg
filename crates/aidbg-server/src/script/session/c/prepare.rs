//! Resolve names, debug layouts and control sites from an immutable snapshot.
//! This runs on the compiler thread before the session admits the program.
use super::*;
use target::{CDependencies,CResolver,CTypes,TypeSource,api::{Graph,Node},cdef::Namespace};
use aidbg_c::{Abi,Arch,Compiler,Error,External,Field,Qualifiers,Shape,Storage,TypeName,Types};
use std::sync::atomic::AtomicU64;

type Frames = BTreeMap<u64,Arc<target::CFramePlan>>;

pub(super) struct Input {
    pub source: Option<TypeSource>,
    pub namespace: Arc<Namespace>,
    pub defs: Definitions,
    pub frames: Frames,
}
pub(super) struct Compiled {
    pub text: String,
    pub plan: Arc<Plan>,
    pub next: Definitions,
}

pub(super) struct Plan {
    pub code:Arc<Program>,
    pub dependencies:Arc<CDependencies>,
    pub imports:Vec<Option<External>>,
    pub functions:Vec<u64>,
    pub shared:bool,
    pub namespace:Option<usize>,
    resolve_us:u64,
    scans:(u64,u64,u64),

    pub sites:BTreeMap<String,u64>,
    pub frames:Frames,
    pub entry_registers:BTreeMap<u64,target::CEntryRegister>,
    pub role:Role,
    pub waits:bool,
}

fn compiler()->Compiler{
    Compiler::new(if cfg!(target_arch="aarch64"){Arch::Aarch64}else{Arch::X86_64},page())
}
struct Layouts<'a> {
    types:CTypes<'a>,
    cancel:&'a AtomicBool,
    source:Option<&'a TypeSource>,
    frames:Frames,
}

fn type_error(e:Box<dyn std::error::Error+Send+Sync>)->Error {
    let text=e.to_string();
    Error::new(if text.contains("ambiguous"){"C_TYPE_AMBIGUOUS"}else{"C_TYPE"},0,text)
}
impl Types for Layouts<'_>{
    fn lookup(&mut self,kind:TypeName,name:&str)->aidbg_c::Result<Option<u32>>{
        if self.cancel.load(Ordering::Relaxed){return Err(Error::new("C_CANCELLED",0,"script cancelled"))}
        self.types.lookup(kind,name).map_err(type_error)
    }
    fn shape(&mut self,ty:u32)->aidbg_c::Result<(Shape,Qualifiers)>{self.types.shape(ty).map_err(type_error)}
    fn field(&mut self,ty:u32,name:&str)->aidbg_c::Result<Option<Field>>{self.types.field(ty,name).map_err(type_error)}
    fn initializer_names(&mut self,ty:u32)->aidbg_c::Result<Option<Vec<String>>>{
        self.types.initializer_names(ty).map_err(type_error)
    }
    fn alignment(&mut self,ty:u32)->aidbg_c::Result<Option<u32>>{self.types.alignment(ty).map_err(type_error)}
    fn may_batch(&mut self,ty:u32)->bool{self.types.may_batch(ty)}
    fn frame_local(&mut self,name:&str,site:Option<&str>,siblings:&[&str])->aidbg_c::Result<(u32,u64)> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let pc=site.map(|symbol| {
            let src=self.source.ok_or_else(||Error::new("C_BIND",0,"target_local needs a live process"))?;
            CResolver::new(src).and_then(|mut r|r.site(symbol)).map_err(at("C_BIND",0))
        }).transpose()?;
        let (ty,plan)=self.types.frame_local(name,pc,siblings).map_err(at("C_FRAME_TYPE",0))?;
        let key=NEXT.fetch_add(1,Ordering::Relaxed);
        self.frames.insert(key,Arc::new(plan));
        Ok((ty,key))
    }
}

fn compatible(g:&Graph,id:usize,abi:Abi)->bool {
    match (&g.nodes[id],abi){
        (Node::Void,Abi::Void)=>true,
        (Node::Pointer{element},Abi::Pointer(bytes))=>!matches!(g.nodes[*element],Node::Function{..})
            && !g.is_reference(id)
            && (bytes==0 || g.size_at(*element).is_none_or(|n|n==0 || n==bytes as usize)),
        (Node::Scalar{..},Abi::Pointer(_))=>false,
        (Node::Scalar{scalar,boolean,..},a)=>scalar==a.name() || (*boolean && a==Abi::UInt(1)),
        _=>false,
    }
}

fn prototype(g:&Graph,f:&aidbg_c::Function)->bool {
    let Node::Function{args,returns,variadic}=&g.nodes[g.root] else{return false};
    !variadic && args.len()==f.params.len() && compatible(g,*returns,f.returns)
        && args.iter().zip(&f.params).all(|(&id,&ty)|compatible(g,id,ty))
}

fn at(code:&'static str,position:u32)->impl Fn(Box<dyn std::error::Error+Send+Sync>)->Error{
    move |e|Error::new(code,position,e.to_string())
}

impl Input {
    pub fn compile(self,text:String,tid:Option<i32>,armed:bool,cancel:&AtomicBool)->Result<Compiled> {
        let Self{source,defs,namespace,frames}=self;
        let deadline=Instant::now()+Duration::from_secs(8);
        let mut layouts=Layouts{types:CTypes::new(source.as_ref(),&namespace,deadline),source:source.as_ref(),cancel,frames};
        let (plan,next)=layouts.compile(&defs,&namespace,&text,tid.is_some(),armed,deadline)
            .map_err(|e|error(e.diagnostic(&text)))?;
        Ok(Compiled{text,plan:Arc::new(plan),next})
    }
}
impl Layouts<'_> {
    fn compile(&mut self,defs:&Definitions,namespace:&Namespace,text:&str,thread:bool,armed:bool,deadline:Instant)
        ->aidbg_c::Result<(Plan,Definitions)> {
        if self.cancel.load(Ordering::Relaxed){return Err(Error::new("C_CANCELLED",0,"compilation cancelled"))}
        let p=compiler().compile(text,self,defs)?;
        let resolve=Instant::now();
        if p.instructions()>262144 || Instant::now()>=deadline {
            return Err(Error::new("C_LIMIT",0,"C module is too large or compilation took too long"))
        }
        let next=defs.extend(&p,page())?;
        let mut owners=vec![];
        for import in &p.imports {
            let owner=next.script_origin(import)?;
            if owner.is_none() && import.write {
                return Err(Error::new("C_WRITE_DENIED",import.position,format!("Direct writes to target object {} are disabled. Pass &local to the target function instead.",import.name)));
            }
            owners.push(owner);
        }
        let storage=next.storage(&p)?;
        let shared=storage==Storage::Shared;
        if storage==Storage::None && let Some(position)=p.first_store() {
            return Err(Error::new("C_WRITE_DENIED",position,"Direct writes to target memory, including target malloc results, are disabled. Use a local like `unsigned value = 37;` and pass &value. Wait for asynchronous use to finish before leaving its scope."));
        }
        if shared || p.requires_thread() {
            let position=p.functions.first().map_or(0,|f|f.position);
            if matches!(self.source,Some(TypeSource::Core(_))){
                return Err(Error::new("C_CORE_READ_ONLY",position,"Core targets support reads and computation with ordinary locals. Target calls and persistent C objects need a live process."));
            }
            if p.requires_thread() && !thread {
                return Err(Error::new("C_THREAD_REQUIRED",position,
                    "Target function calls require c_run({src,tid}). Use info threads to select the calling thread. No call dispatched."));
            }
        }
        let mut functions=vec![];
        let mut imports=vec![];
        let mut dependencies=CDependencies::default();
        let mut sites=BTreeMap::new();
        let mut entry_registers=BTreeMap::new();
        let waits=p.controls().any(|(c,_)|matches!(c,Control::Wait{..}));
        let pauses=p.controls().any(|(c,_)|matches!(c,Control::Pause(_)));
        for (op,pos) in p.controls(){
            if let Control::Reg(name)=op && crate::regs::integer_name(name).is_none(){
                return Err(Error::new("C_REGISTER",pos,format!("Unknown integer register {name:?} on {}. Use aidbg_reg(\"pc\") or check GDB info registers.",crate::regs::ARCH)));
            }
        }
        if armed && !waits {return Err(Error::new("C_NO_WAIT",0,"until=armed needs an aidbg_breakpoint or aidbg_wait block. Omit until for a normal program."))}
        if (waits || pauses) && !matches!(self.source,Some(TypeSource::Live{..})) {
            return Err(Error::new("C_LIVE_REQUIRED",0,"aidbg_breakpoint, aidbg_wait and aidbg_pause need a live target"));
        }
        let role=if !p.shareable() || shared || pauses || !defs.same(&next) { Role::Exclusive }
            else if waits {Role::Observer} else {Role::Reader};
        if matches!(self.source,Some(TypeSource::Core(_))) && role!=Role::Reader {
            return Err(Error::new("C_CORE_READ_ONLY",0,"core files support independent read-only programs"));
        }
        if waits || !p.functions.is_empty() || owners.iter().any(Option::is_none) || p.definitions().next().is_some() || p.timings.queries>0 {
            let mut resolver=self.source.map(CResolver::new).transpose().map_err(at("C_BIND",0))?;
            for (op,pos) in p.controls() {
                if let Control::Wait{symbols}=op {
                    let mut addresses=BTreeSet::new();
                    for symbol in symbols {
                        let address=resolver.as_mut().ok_or_else(||Error::new("C_BIND",pos,"no process"))?
                            .site(symbol).map_err(at("C_BIND",pos))?;
                        if !addresses.insert(address){return Err(Error::new("C_SITE_ALIAS",pos,format!("{} aliases another entry in this wait",symbol)))}
                        sites.insert(symbol.clone(),address);
                    }
                }
            }
            if let Some(ref r)=resolver {
                for (op,_) in p.controls() {
                    if let Control::Capture{key,..}=op
                        && let Some(frame)=self.frames.get(key)
                        && let Some(location)=r.entry_register(frame) {
                        entry_registers.insert(*key,location);
                    }
                }
                for (name,pos) in p.definitions() {
                    if r.occupied(name).map_err(at("C_BIND",pos))? {
                        return Err(Error::new("C_GLOBAL_EXISTS",pos,format!("Target symbol {name:?} already exists. Use a compatible extern declaration or choose a different name.")));
                    }
                }
            }
            for (import,owner) in p.imports.iter().zip(&owners) {
                if owner.is_some(){imports.push(None);continue}
                let r=resolver.as_mut().ok_or_else(||Error::new("C_BIND",import.position,"attach a target or open a core before reading an extern"))?;
                let loc=import.location.as_ref().map(|(m,rva)|(m.as_str(),*rva));
                let address=r.object(&import.name,import.size,loc)
                    .map_err(at(if loc.is_some(){"C_LOCATION_INVALID"}else{"C_BIND"},import.position))?;
                let batch=address.batch && import.batchable
                    && (loc.is_some() || self.types.plain_object(&import.name,address.module.as_deref()));
                imports.push(Some(External{address:address.address,batch,volatile:import.volatile}));
            }
            for f in &p.functions {
                let r=resolver.as_mut().ok_or_else(||Error::new("C_BIND",f.position,"target call requires a live process"))?;
                let (address,signatures)=r.function(&f.name,namespace).map_err(at("C_BIND",f.position))?;
                if signatures.iter().any(|g|!prototype(g,f)){
                    return Err(Error::new("C_ABI",f.position,format!("The C prototype of {} conflicts with the target debug information. Check its parameters and return type before calling.",f.name)));
                }
                functions.push(address);
            }
            if let Some(r)=resolver{dependencies=r.finish();}
        } else {imports.resize(p.imports.len(),None)}
        let scans=self.types.take_scan_counts();
        let resolve_us=resolve.elapsed().as_micros() as u64;
        let namespace=(p.timings.queries>0 || !functions.is_empty()).then(||namespace.revision());
        let frames=std::mem::take(&mut self.frames);
        Ok((Plan{code:Arc::new(p),dependencies:Arc::new(dependencies),imports,functions,shared,resolve_us,scans,namespace,
            sites,frames,entry_registers,role,waits},next))
    }
}

impl Plan {
    pub fn record(&self,script:u64) {
        let plan=self;
        let p=&self.code;
            let t=p.timings;
            let (indexed_names,name_dies,member_dies)=plan.scans;
            crate::audit::record(||crate::audit::Event::CCompile{script,site:0,unit:p.id(),dynamic:false,
                parse_us:t.parse.as_micros() as u64,lower_us:t.lower.as_micros() as u64,optimize_us:t.optimize.as_micros() as u64,
                emit_us:t.emit.as_micros() as u64,resolve_us:plan.resolve_us,types_us:t.types.as_micros() as u64,
                queries:t.queries,names:t.names,fields:t.fields,alignments:t.alignments,indexed_names,name_dies,member_dies,
                stack:p.stack_bytes,ops:p.instructions()});
    }
}
