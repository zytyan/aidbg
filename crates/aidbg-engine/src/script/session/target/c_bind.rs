//! All symbol search and ELF work runs on the checker. The session only
//! validates the mapped instances before using prepared addresses.
use super::*;
use modules::{Backing,Mapping};

pub struct CAddress {
    pub address:u64,
    pub batch:bool,
    /// The symbol's actual ELF, also for an object in anonymous BSS.
    pub module:Option<String>,
}

#[derive(Default)]
pub struct CDependencies {
    live:Option<(i32,u64)>,
    executable:Vec<(Backing,Mapping)>,
    ranges:Vec<(Backing,Mapping,u64,u64)>,
}

pub struct CResolver<'a> {
    source:&'a TypeSource,
    entries:Vec<(Backing,Mapping)>,
    dependencies:CDependencies,
}

fn executable(entries:&[(Backing,Mapping)])->impl Iterator<Item=&(Backing,Mapping)> {
    entries.iter().filter(|(b,m)|b.inode!=0 && m.executable())
}

impl CDependencies {
    pub fn validate(&self,target:&Target)->Result<()> {
        self.validate_hit(target,false)
    }
    pub fn validate_hit(&self,target:&Target,startup:bool)->Result<()> {
        let Some(identity)=self.live else {return Ok(())};
        let Target::Live(live)=target else {return Err(error("C target changed"))};
        if (live.pid,live.start)!=identity {return Err(error("C target changed"))}
        live.verify()?;
        let entries=modules::map_entries(&live.root)?;
        // At exec the loader has not mapped the runtime libraries yet.
        // Existing images and every prepared address must still match.
        if startup && self.executable.iter().all(|entry|entries.contains(entry)){
            return self.validate_ranges(&entries)
        }
        self.validate_maps(&entries)
    }
    pub(in crate::script::session) fn validate_maps(&self,entries:&[(Backing,Mapping)])->Result<()> {
        if self.live.is_none() {return Ok(())}
        if !executable(entries).eq(self.executable.iter()){
            return Err(error("executable mappings changed. The compiled C program is stale"));
        }
        self.validate_ranges(entries)
    }
    fn validate_ranges(&self,entries:&[(Backing,Mapping)])->Result<()> {
        for (file,m,first,last) in &self.ranges {
            if !entries.iter().any(|(now,range)|now==file && range.contains(*first)
                && range.contains(*last) && m.perms==range.perms
                && (file.inode==0 || m.file_offset(*first)==range.file_offset(*first))) {
                return Err(error(format!("mapping of C address 0x{first:x} changed")))
            }
        }
        Ok(())
    }
}

impl<'a> CResolver<'a> {
    pub fn new(source:&'a TypeSource)->Result<Self> {
        let mut dependencies=CDependencies::default();
        let entries=match source {
            TypeSource::Live{pid,root,start,..}=>{
                if procfs::start_ticks(root)?!=*start{return Err(error("debugger target changed"))}
                let entries=modules::map_entries(root)?;
                dependencies.live=Some((*pid,*start));
                dependencies.executable=executable(&entries).cloned().collect();
                entries
            }
            TypeSource::Core(core)=>core.session_mappings().into_iter().map(|m|{
                (Backing{major:0,minor:0,inode:0,path:m.name.unwrap_or_default().into_bytes()},
                 Mapping{start:m.start.0,end:m.end.0,offset:m.offset.0,perms:m.prot})
            }).collect(),
            TypeSource::File(_)=>return Err(error("c_run needs a process or core")),
        };
        Ok(Self{source,entries,dependencies})
    }

    pub fn finish(self)->CDependencies {self.dependencies}

    fn rows(&self,name:&str)->Result<Vec<api::SymbolInfo>> {
        let lookup=match self.source {
            TypeSource::Live{pid,extra,..}=>SymbolLookup::Live(*pid,extra),
            TypeSource::Core(core)=>SymbolLookup::Core(core),
            TypeSource::File(_)=>return Err(error("c_run needs a process or core")),
        };
        lookup.rows(name,SymbolMatch::Exact,None,2)
    }

    pub fn occupied(&self,name:&str)->Result<bool>{Ok(!self.rows(name)?.is_empty())}

    fn unique(&self,name:&str,kind:&str)->Result<api::SymbolInfo>{
        let mut rows=self.rows(name)?;
        if rows.is_empty(){return Err(error(format!("no {kind} symbol {name:?} in the current target")))}
        if rows.len()!=1{return Err(error(format!("ambiguous {kind} symbol {name:?}. Inspect the loaded modules and use a unique symbol or an explicit object @module+0xRVA")))}
        let row=rows.pop().unwrap();
        if row.kind.as_deref()!=Some(kind) {
            return Err(error(format!("{name:?} is not a {kind} symbol. TLS and indirect functions require a resolved address")));
        }
        Ok(row)
    }

    fn range(&mut self,address:u64,size:usize,code:bool)->Result<CAddress> {
        let end=address.checked_add(size.max(1) as u64).ok_or("C object address overflow")?;
        let mut cursor=address;
        let mut batch=!code;
        while cursor<end {
            let Some((file,m))=self.entries.iter().find(|(_,m)|m.contains(cursor)) else {
                return Err(error(format!("0x{cursor:x} is outside the target mappings")));
            };
            if if code{!m.executable()}else{!m.perms.starts_with('r')} {
                return Err(error(format!("C address 0x{cursor:x} has incompatible mapping permissions {}",m.perms)));
            }
            batch &= matches!(m.perms.as_str(),"r--p"|"rw-p")
                && (file.path.is_empty() || file.path.starts_with(b"[anon:") ||
                    (file.path.starts_with(b"/") && ![b"/dev/",b"/sys/"].iter().any(|p|file.path.starts_with(*p)) && !file.path.starts_with(b"/proc/")));
            let next=end.min(m.end);
            if self.dependencies.live.is_some() {
                self.dependencies.ranges.push((file.clone(),m.clone(),cursor,next-1));
            }
            cursor=next;
        }
        Ok(CAddress{address,batch,module:None})
    }

    fn relative(&self,filter:&str,rva:u64,size:usize)->Result<u64>{
        if let TypeSource::Core(core)=self.source {return core.c_relative(filter,rva,size)}
        let TypeSource::Live{root,..}=self.source else{return Err(error("missing live address space"))};
        let space=modules::group_mappings(self.entries.clone());
        let exe=fs::metadata(root.join("exe")).ok();
        let mut result=None;
        for module in space.modules.iter().filter(|m|symbols::matches_module_path(&m.path(),filter)) {
            let bytes=symbols::unwind_bytes(root,module,exe.as_ref(),128*1024*1024)?;
            let file=object::File::parse(bytes.as_slice())?;
            let layout=modules::Layout::new(&file,module)?;
            if result.is_some() || layout.instances.len()!=1 {
                return Err(error(format!("expected one loaded instance of {filter:?}")));
            }
            let instance=layout.instances[0];
            let link=layout.elf_base.checked_add(rva).ok_or("C module RVA overflow")?;
            let last=link.checked_add(size.saturating_sub(1) as u64).ok_or("C object end overflow")?;
            let address=instance.base.checked_add(rva).ok_or("C runtime address overflow")?;
            if layout.runtime(instance,link,module,&space.anonymous)!=Some(address)
                || layout.runtime(instance,last,module,&space.anonymous).is_none()
                || !modules::load_segments(&file).any(|s|s.contains(link) && s.contains(last)) {
                return Err(error(format!("object @{filter}+0x{rva:x} is outside its load segment")));
            }
            result=Some(address);
        }
        result.ok_or_else(||error(format!("module {filter:?} is not loaded")))
    }

    pub fn object(&mut self,name:&str,size:usize,location:Option<(&str,u64)>)->Result<CAddress> {
        if let Some((module,rva))=location {
            return self.range(self.relative(module,rva,size)?,size,false)
        }
        let row=self.unique(name,"data")?;
        if let Some(bytes)=row.size.map(|n|n.get()).filter(|&n|n>0)
            && size as u64>bytes as u64 {
            return Err(error(format!("C declaration of {name} spans {size} bytes, symbol size is {bytes}")))
        }
        let mut result=self.range(row.address.0,size,false)?;
        result.module=row.module;
        Ok(result)
    }

    /// Compile-time only. validate_hit rechecks the executable and all
    /// bound site mappings before dispatching each hit.
    pub fn entry_register(&self,plan:&CFramePlan)->Option<CEntryRegister> {
        let TypeSource::Live{root,dwarf,..}=self.source else{return None};
        if !dwarf.is_empty(){return None}
        let location=plan.entry_register(root)?;
        self.dependencies.ranges.iter().any(|(_,m,first,last)|
            m.executable() && *first==location.pc && *last==location.pc).then_some(location)
    }

    pub fn site(&mut self,name:&str)->Result<u64> {
        let row=self.unique(name,"text")?;
        Ok(self.range(row.address.0,1,true)?.address)
    }

    pub fn function(&mut self,name:&str,namespace:&cdef::Namespace)->Result<(u64,Vec<api::Graph>)>{
        use symbols::inspect::type_graph::TypeNameMatch;
        let row=self.unique(name,"text")?;
        let address=self.range(row.address.0,1,true)?.address;
        let mut signatures=Vec::new();
        if let Some(g)=namespace.declared(aidbg_model::TypeOrigin::Function,name) {signatures.push(g)}
        let module=match self.source {
            TypeSource::Live{dwarf,..} if dwarf.is_empty()=>row.module.as_deref(),
            _=>None
        };
        let mut types=self.source.type_graphs(name,TypeNameMatch::Expression,true,0,3,module)?
            .into_iter().map(|(_,g)|g).filter(|g|matches!(g.nodes[g.root],api::Node::Function{..}));
        if let Some(g)=types.next(){
            if types.next().is_some(){return Err(error(format!("ambiguous DWARF prototype for {name}")))}
            signatures.push(g);
        }
        Ok((address,signatures))
    }
}
