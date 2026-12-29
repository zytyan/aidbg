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
    pub queries:BTreeMap<String,Arc<str>>,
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
    fn enumerator(&mut self,name:&str)->aidbg_c::Result<Option<i128>> {
        if self.cancel.load(Ordering::Relaxed){return Err(Error::new("C_CANCELLED",0,"script cancelled"))}
        self.types.enumerator(name).map_err(type_error)
    }
    fn shape(&mut self,ty:u32)->aidbg_c::Result<(Shape,Qualifiers)>{self.types.shape(ty).map_err(type_error)}
    fn field(&mut self,ty:u32,name:&str)->aidbg_c::Result<Option<Field>>{self.types.field(ty,name).map_err(type_error)}
    fn initializer_names(&mut self,ty:u32)->aidbg_c::Result<Option<Vec<String>>>{
        self.types.initializer_names(ty).map_err(type_error)
    }
    fn alignment(&mut self,ty:u32)->aidbg_c::Result<Option<u32>>{self.types.alignment(ty).map_err(type_error)}
    fn may_batch(&mut self,ty:u32)->bool{self.types.may_batch(ty)}
    fn frame_local(&mut self,name:&str,site:Option<&str>,siblings:&[&str])->aidbg_c::Result<(u32,u64)> {
        self.local(name,site,siblings,false)
    }
    fn selected_local(&mut self,name:&str,function:Option<&str>,siblings:&[&str])->aidbg_c::Result<(u32,u64)> {
        self.local(name,function,siblings,true)
    }
    fn query_variable(&mut self,name:&str,site:Option<&str>,frame:bool,selected:bool)->aidbg_c::Result<Option<(u32,Option<u64>)>> {
        let pc=self.pc(site)?;
        let binding=self.types.query_variable(name,pc,frame,selected).map_err(at("C_GDB",0))?;
        Ok(binding.map(|(ty,plan)|(ty,plan.map(|p|self.save(p)))))
    }
}
impl Layouts<'_>{
    fn pc(&self,site:Option<&str>)->aidbg_c::Result<Option<u64>> {
        site.map(|symbol| {
            let src=self.source.ok_or_else(||Error::new("C_BIND",0,"target_local needs a live process"))?;
            CResolver::new(src).and_then(|mut r|r.site(symbol)).map_err(at("C_BIND",0))
        }).transpose()
    }
    fn save(&mut self,plan:target::CFramePlan)->u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let key=NEXT.fetch_add(1,Ordering::Relaxed);
        self.frames.insert(key,Arc::new(plan));
        key
    }
    fn local(&mut self,name:&str,site:Option<&str>,siblings:&[&str],selected:bool)->aidbg_c::Result<(u32,u64)> {
        let pc=self.pc(site)?;
        let (ty,plan)=self.types.frame_local(name,pc,siblings,selected).map_err(at("C_FRAME_TYPE",0))?;
        Ok((ty,self.save(plan)))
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
        let mut p=compiler().compile(text,self,defs)?;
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
        let mut queries=BTreeMap::new();
        let mut entry_registers=BTreeMap::new();
        let waits=p.controls().any(|(c,_)|matches!(c,Control::Wait{..}));
        let metadata=p.controls().any(|(c,_)|matches!(c,Control::Gdb(_)));
        let pauses=p.controls().any(|(c,_)|matches!(c,Control::Pause(_)));
        for (op,pos) in p.controls(){
            if let Control::ShowSignals(filter)=op{
                if !matches!(self.source,Some(TypeSource::Live{..})){
                    return Err(Error::new("C_LIVE_REQUIRED",pos,"info signals needs a live target"));
                }
                if let Some(name)=filter{
                    target::parse_signal(name).map_err(|e|Error::new("C_GDB",pos,e.to_string()))?;
                }
            }
            let regs=match op{
                Control::Reg(name)=>std::slice::from_ref(name),
                Control::ShowRegisters(v)=>v.as_slice(),_=>&[],
            };
            for name in regs {
                if crate::regs::integer_part(name).is_none(){
                    return Err(Error::new("C_REGISTER",pos,format!("Unknown integer register {name:?} on {}. Use aidbg_reg(\"pc\") or check GDB info registers.",crate::regs::ARCH)));
                }
            }
        }
        if armed && !waits {return Err(Error::new("C_NO_WAIT",0,"until=armed needs an event block such as aidbg_listen(once) { aidbg_breakpoint(\"work\") { ... } }. Omit until for a normal program."))}
        if (waits || pauses) && !matches!(self.source,Some(TypeSource::Live{..})) {
            return Err(Error::new("C_LIVE_REQUIRED",0,"Event blocks and aidbg_pause need a live target"));
        }
        let role=if !p.shareable() || shared || pauses || !defs.same(&next) { Role::Exclusive }
            else if waits {Role::Observer} else {Role::Reader};
        if matches!(self.source,Some(TypeSource::Core(_))) && role!=Role::Reader {
            return Err(Error::new("C_CORE_READ_ONLY",0,"core files support independent read-only programs"));
        }
        let frames_by_name=p.controls().any(|(c,_)|matches!(c,Control::Frame(Some(_))));
        if waits || metadata || frames_by_name || !p.functions.is_empty() || owners.iter().any(Option::is_none) || p.definitions().next().is_some() || p.timings.queries>0 {
            let mut resolver=self.source.map(CResolver::new).transpose().map_err(at("C_BIND",0))?;
            let mut query_bytes=0;
            for (op,pos) in p.controls() {
                if let Control::Gdb(query)=op && !queries.contains_key(query){
                    if Instant::now()>=deadline || self.cancel.load(Ordering::Relaxed){return Err(Error::new("C_LIMIT",pos,"metadata query cancelled or timed out"))}
                    let result=resolver.as_mut().ok_or_else(||Error::new("C_GDB",pos,"attach a process or open a core first"))?
                        .prepare_query(query,namespace).map_err(at("C_GDB",pos))?;
                    query_bytes+=result.len();
                    if query_bytes>MAX_OUTPUT{return Err(Error::new("C_LIMIT",pos,"prepared query results exceed 1 MiB"))}
                    queries.insert(query.clone(),Arc::<str>::from(result));
                }
                if let Control::Wait{sites:entries,..}=op {
                    let mut addresses=BTreeSet::new();
                    for entry in entries {
                        let Site::Break{location:Location::Name(symbol),kind,..}=entry else{continue};
                        let address=resolver.as_mut().ok_or_else(||Error::new("C_BIND",pos,"no process"))?
                            .site(symbol).map_err(at("C_BIND",pos))?;
                        if !addresses.insert((address,*kind==BreakKind::Return)){return Err(Error::new("C_SITE_ALIAS",pos,format!("{} aliases another entry in aidbg_listen",symbol)))}
                        sites.insert(symbol.clone(),address);
                    }
                }
                if let Control::Frame(Some(name))=op{
                    let address=resolver.as_mut().ok_or_else(||Error::new("C_BIND",pos,"no process"))?
                        .site(name).map_err(at("C_BIND",pos))?;
                    sites.insert(name.clone(),address);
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
            for (import,owner) in p.imports.iter_mut().zip(&owners) {
                if owner.is_some(){imports.push(None);continue}
                let r=resolver.as_mut().ok_or_else(||Error::new("C_BIND",import.position,"attach a target or open a core before reading an extern"))?;
                let loc=import.location.as_ref().map(|(m,rva)|(m.as_str(),*rva));
                let declared=(!import.incomplete_array()).then_some(import.size);
                let address=r.object(&import.name,declared,loc)
                    .map_err(at(if loc.is_some(){"C_LOCATION_INVALID"}else{"C_BIND"},import.position))?;
                import.size=address.size;
                let batch=address.batch && import.size!=0 && import.batchable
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
        let namespace=(metadata || p.timings.queries>0 || !functions.is_empty()).then(||namespace.revision());
        let frames=std::mem::take(&mut self.frames);
        Ok((Plan{code:Arc::new(p),dependencies:Arc::new(dependencies),imports,functions,shared,resolve_us,scans,namespace,
            sites,queries,frames,entry_registers,role,waits},next))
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

pub(super) struct BoundGroup{
    pub symbols:Vec<String>,
    pub entries:Vec<target::CProbe>,
    pub bindings:CDependencies,
    pub timeout:Duration,
    pub window:Window,
    pub position:u32,
}
impl Plan {
    /// Arguments have already run exactly once in the VM. Resolve any
    /// computed locations off the trace owner and before the first stop.
    pub fn group(&self,source:TypeSource,sites:Vec<Site>,window:Window,args:Vec<u64>,position:u32)->Result<BoundGroup>{
        use aidbg_engine::breakpoint::{Kind,WatchAccess};
        use target::CProbe;
        let mut r=CResolver::new(&source)?;
        let mut symbols=vec![];
        let mut entries=vec![];
        let timeout=match window {
            Window::Default{..}=>match std::env::var("AIDBG_LISTEN_TIMEOUT_MS") {
                Ok(value)=>value.parse::<u64>().ok().filter(|v|*v>0).map(Duration::from_millis)
                    .ok_or("C_WAIT_TIMEOUT: AIDBG_LISTEN_TIMEOUT_MS must be a positive integer")?,
                Err(std::env::VarError::NotPresent)=>Duration::from_secs(60),
                Err(_)=>return Err(error("C_WAIT_TIMEOUT: invalid AIDBG_LISTEN_TIMEOUT_MS")),
            }
            Window::Timeout{..}=>Duration::from_nanos(args[0]),
            Window::Milliseconds=>Duration::from_millis(args[0]),
        };
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(error("C_WAIT_TIMEOUT: use a positive duration such as aidbg_timeout(2s) { break; }"))
        }
        let mut rest=&args[1..];
        for site in sites{
            let (values,next)=rest.split_at_checked(site.operands()).ok_or("missing event operands")?;
            rest=next;
            let (symbol,entry)=match site{
                Site::Break{kind,location,tids}=>{
                    let tids=values[values.len()-tids..].iter().map(|&tid|
                        i32::try_from(tid).ok().filter(|v|*v>0).ok_or("C_THREAD_STALE: tid(...) expects positive Linux TIDs")
                    ).collect::<std::result::Result<Vec<_>,_>>()?;
                    if tids.iter().collect::<BTreeSet<_>>().len()!=tids.len() {
                        return Err(error("C_CONTROL: list each thread once in tid(...)"))
                    }
                    let (name,address)=match location {
                        Location::Name(name)=>{
                            let address=match self.sites.get(&name){Some(&pc)=>pc,None=>r.site(&name)?};
                            (name,address)
                        }
                        Location::Address=>(format!("0x{:x}",values[0]),values[0]),
                        Location::StringPointer=>return Err(error("C_BIND: invalid location string")),
                    };
                    if kind==BreakKind::Return{
                        r.return_entry(address)?;
                        (format!("return {name}"),CProbe::Return{entry:address})
                    }else{
                        let (symbol,kind)=if kind==BreakKind::Software{(format!("software {name}"),Kind::Software)}
                            else{(name,Kind::Hardware)};
                        r.probe(address,kind)?;
                        (symbol,CProbe::Point{address,kind,tids})
                    }
                }
                Site::Watch=>{
                    let [address,length,mode]=*values else{return Err(error("missing watchpoint operands"))};
                    if !matches!(length,1|2|4|8) || !address.is_multiple_of(length){
                        return Err(error("C_WATCH: watch 1, 2, 4 or 8 bytes at a naturally aligned target address"))
                    }
                    let access=match mode{
                        1=>WatchAccess::Write,
                        2 if cfg!(target_arch="aarch64")=>WatchAccess::Read,
                        2=>return Err(error("C_WATCH: x86-64 cannot watch reads alone. Use AIDBG_ACCESS for reads and writes.")),
                        3=>WatchAccess::ReadWrite,
                        _=>return Err(error("C_WATCH: use AIDBG_WRITE, AIDBG_ACCESS or AIDBG_READ (AArch64)")),
                    };
                    let kind=Kind::Watch{length:length as usize,access};
                    r.probe(address,kind)?;
                    (format!("watch {} 0x{address:x}/{length}",access.name()),CProbe::Point{address,kind,tids:vec![]})
                }
                Site::Signal=>{
                    let n=i32::try_from(values[0]).map_err(|_|error("C_SIGNAL: expected a Linux signal number"))?;
                    (format!("signal {n}"),CProbe::Signal(n))
                }
                Site::Syscall=>{
                    let [number,phase]=*values else{return Err(error("missing syscall operands"))};
                    if number>i32::MAX as u64 || !(1..=3).contains(&phase){
                        return Err(error("C_SYSCALL: use a syscall number from <sys/syscall.h> and AIDBG_ENTRY, AIDBG_EXIT or AIDBG_BOTH"))
                    }
                    let label=match phase{1=>"entry",2=>"exit",_=>"both"};
                    (format!("syscall {number} {label}"),CProbe::Syscall{number,phase:phase as u8})
                }
            };
            entries.push(entry);
            symbols.push(symbol);
        }
        if !rest.is_empty(){return Err(error("unexpected event operands"))}
        let bindings=r.finish().with_program(&self.dependencies)?;
        Ok(BoundGroup{symbols,entries,bindings,timeout,window,position})
    }
}
