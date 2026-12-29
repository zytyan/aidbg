//! All symbol search and ELF work runs on the checker. The session only
//! validates the mapped instances before using prepared addresses.
use super::*;
use modules::{Backing,Mapping};
mod queries;

pub struct CAddress {
    pub address:u64,
    pub size:usize,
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
    /// Combine the program's static imports and this group's evaluated
    /// operands on the checker. Both must refer to the same target and code
    /// images. A hit can then validate all ranges against one fresh maps read.
    pub fn with_program(mut self,program:&Self)->Result<Self>{
        if self.live.is_none() || self.live!=program.live || self.executable!=program.executable{
            return Err(error("C_PROGRAM_STALE: target or executable mappings changed before arming"))
        }
        self.ranges.extend_from_slice(&program.ranges);
        Ok(self)
    }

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

impl TypeSource {
    pub(super) fn function_entry(&self,row:&api::SymbolInfo,compat:Option<u64>)->Result<(u64,Option<String>)>{
        if !row.ifunc {return Ok((row.address.0,Some(row.name.clone())))}
        let TypeSource::Live{pid,..}=self else{return Err(error("resolving an IFUNC requires a live target"))};
        symbols::resolved_ifunc(*pid,&row.name,row.address.0,compat)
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

    fn lookup(&self)->Result<SymbolLookup<'_>> {
        Ok(match self.source {
            TypeSource::Live{pid,extra,..}=>SymbolLookup::Live(*pid,extra),
            TypeSource::Core(core)=>SymbolLookup::Core(core),
            TypeSource::File(_)=>return Err(error("c_run needs a process or core")),
        })
    }
    fn rows(&self,name:&str,data:bool)->Result<Vec<api::SymbolInfo>> {
        let (module,name)=qualified_name(name);
        let lookup=self.lookup()?;
        if !data && module.is_none() && let TypeSource::Live{root,..}=self.source {
            return lookup.extern_functions(root,name)
        }
        let raw=lookup.rows(name,SymbolMatch::Exact,module,if data{2}else{3})?;
        if !data || !raw.is_empty(){return Ok(raw)}
        // On the supported Itanium C++ ABI targets an unqualified file
        // static uses _ZL<length><identifier>. Check that exact spelling
        // before demangling, so each fresh script definition does not
        // need the full C++ name index of every loaded library.
        let local=format!("_ZL{}{name}",name.len());
        let named=lookup.rows(&local,SymbolMatch::Exact,module,2)?;
        if named.iter().all(|r|r.demangled_name.as_deref()==Some(name)){
            Ok(named)
        }else{Ok(vec![])}
    }

    pub fn occupied(&self,name:&str)->Result<bool>{Ok(!self.rows(name,true)?.is_empty())}

    fn unique(&self,name:&str,kind:&str)->Result<(api::SymbolInfo,Option<u64>)>{
        let mut rows=self.rows(name,kind=="data")?;
        if rows.is_empty(){
            let list=if kind=="data"{"info variables"}else{"info functions"};
            return Err(error(format!("no {kind} symbol {name:?} in the current target. Try {list} {name} or info address {name}")))
        }
        let other=if kind=="text" && rows.len()==2 && rows[0].ifunc!=rows[1].ifunc
            && rows[0].module==rows[1].module && rows.iter().all(|r|r.kind.as_deref()==Some("text")){
            Some(rows.remove(usize::from(rows[0].ifunc)).address.0)
        }else{None};
        if rows.len()!=1{return Err(error(format!("ambiguous {kind} symbol {name:?}. Inspect the loaded modules and use a unique symbol or an explicit object @module+0xRVA")))}
        let row=rows.pop().unwrap();
        if row.kind.as_deref()!=Some(kind) {
            return Err(error(format!("{name:?} is not a {kind} symbol. TLS and indirect functions require a resolved address")));
        }
        Ok((row,other))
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
        Ok(CAddress{address,size,batch,module:None})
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

    pub fn object(&mut self,name:&str,declared:Option<usize>,location:Option<(&str,u64)>)->Result<CAddress> {
        if let Some((module,rva))=location {
            let size=declared.unwrap_or(0);
            return self.range(self.relative(module,rva,size)?,size,false)
        }
        let (row,_)=self.unique(name,"data")?;
        let bytes=row.size.and_then(|n|usize::try_from(n.get()).ok()).filter(|&n|n>0);
        // For T a[] the ELF symbol size bounds reads without changing sizeof
        // in C. With no extent, validate the base and read on demand only.
        let size=declared.or(bytes).unwrap_or(0);
        if let Some(bytes)=bytes && size>bytes {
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
        let name=name.trim();
        let raw=name.strip_prefix('*').unwrap_or(name);
        let address=if raw.starts_with("0x") || raw.starts_with("0X") || raw.bytes().all(|c|c.is_ascii_digit()) {
            aidbg_model::VAddr::parse_hex_or_dec(raw)?.0
        }else if let Some((module,rva))=raw.rsplit_once("+0x") {
            self.relative(module,u64::from_str_radix(rva,16)?,1)?
        }else if let Some((file,line))=name.rsplit_once(':')
            && !file.ends_with(':') && let Ok(line)=line.parse::<u64>() {
            match self.source.line_sites(file,line)?.as_slice() {
                []=>return Err(error(format!("no executable line at {name:?}. Check info line {name}"))),
                [(_,pc)]=>*pc,
                rows=>return Err(error(format!("ambiguous source location {name:?} has {} addresses. Use a full path or a specific PC from info line {name}",rows.len()))),
            }
        }else{
            let row=self.lookup()?.unique(name)?.ok_or_else(||error(format!("no text symbol {name:?} in the current target. Try info functions NAME or module!function")))?;
            if row.kind.as_deref()!=Some("text"){return Err(error(format!("{name:?} is not a text symbol")))}
            self.source.function_entry(&row,None)?.0
        };
        if cfg!(target_arch="aarch64") && address%4!=0{return Err(error("instruction address must be 4-byte aligned on AArch64"))}
        Ok(self.range(address,1,true)?.address)
    }

    pub fn return_entry(&mut self,address:u64)->Result<()> {
        let TypeSource::Live{pid,..}=self.source else{return Err(error("expected a live target"))};
        if !matches!(symbols::symbol_at(*pid,address)?,Some(api::AddressMatch::Symbol(sym))
            if sym.address.0==address && sym.kind.as_deref()==Some("text")){
            return Err(error("C_RETURN: aidbg_return requires an exact function entry. Use aidbg_breakpoint for an interior PC."))
        }
        self.probe(address,Kind::Hardware)
    }

    /// Check raw operands on the read worker, before interrupting a thread.
    /// The whole group revalidates the recorded mappings under stop ownership.
    pub fn probe(&mut self,address:u64,kind:Kind)->Result<()> {
        if let Kind::Watch{length,..}=kind {
            self.range(address,length,false)?;
            return Ok(())
        }
        let TypeSource::Live{#[cfg(target_arch="x86_64")]pid,root,..}=self.source else{return Err(error("expected a live target"))};
        if cfg!(target_arch="aarch64") && !address.is_multiple_of(4){return Err(error("instruction address must be 4-byte aligned on AArch64"))}
        self.range(address,if cfg!(target_arch="aarch64"){4}else{1},true)?;
        if kind!=Kind::Software{return Ok(())}
        if modules::private_code_mapping(root,address,true)?.is_none(){
            return Err(error("software breakpoints require a private executable mapping"))
        }
        // A byte in the middle of an x86 instruction can be executable but
        // patching it changes the instruction's operands. Validate the path
        // from a known entry. A hardware execution point never patches text.
        #[cfg(target_arch="x86_64")]
        {
            let invalid=||error(format!("cannot verify an instruction boundary at 0x{address:x}. Use aidbg_breakpoint at a known PC or a named entry"));
            let Some(api::AddressMatch::Symbol(sym))=symbols::symbol_at(*pid,address)? else{return Err(invalid())};
            if sym.kind.as_deref()!=Some("text") || sym.r#match.as_deref()==Some("nearest"){return Err(invalid())}
            let n=address.checked_sub(sym.address.0).filter(|n|*n<=64*1024).ok_or_else(invalid)? as usize;
            if n>0 {
                let mut bytes=vec![0;n];
                if crate::trace::read_process_memory(*pid,sym.address.0,&mut bytes)?!=n{return Err(invalid())}
                let (decoder,_)=disassembly::decoder(regs::ARCH)?;
                let decoded=decoder.disasm_all(&bytes,sym.address.0)?;
                if decoded.iter().map(|i|i.bytes().len()).sum::<usize>()!=n{return Err(invalid())}
            }
        }
        Ok(())
    }

    pub fn function(&mut self,name:&str,namespace:&cdef::Namespace)->Result<(u64,Vec<api::Graph>)>{
        use symbols::inspect::type_graph::TypeNameMatch;
        let (row,compat)=self.unique(name,"text")?;
        let (entry,implementation)=self.source.function_entry(&row,compat)?;
        let address=self.range(entry,1,true)?.address;
        let mut signatures=Vec::new();
        if let Some(g)=namespace.declared(aidbg_model::TypeOrigin::Function,name) {signatures.push(g)}
        let Some(implementation)=implementation else{return Ok((address,signatures))};
        let module=match self.source {
            TypeSource::Live{dwarf,..} if dwarf.is_empty()=>row.module.as_deref(),
            _=>None
        };
        let mut types=self.source.type_graphs(&implementation,TypeNameMatch::Expression,true,0,3,module)?
            .into_iter().map(|(_,g)|g).filter(|g|matches!(g.nodes[g.root],api::Node::Function{..}));
        if let Some(g)=types.next(){
            if types.next().is_some(){return Err(error(format!("ambiguous DWARF prototype for {name}")))}
            signatures.push(g);
        }
        Ok((address,signatures))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn group_requires_the_program_images_and_both_sets_of_ranges(){
        let map=|inode,start,perms:&str|{
            (Backing{major:1,minor:0,inode,path:b"/fixture".to_vec()},
             Mapping{start,end:start+4096,offset:0,perms:perms.to_owned()})
        };
        let code=map(1,4096,"r-xp");
        let data=map(1,8192,"rw-p");
        let watch=map(2,12288,"rw-p");
        let make=|pid,i:&(Backing,Mapping)|CDependencies{
            live:Some((pid,9)),executable:vec![code.clone()],
            ranges:vec![(i.0.clone(),i.1.clone(),i.1.start,i.1.start+3)],
        };
        let program=make(33,&data);
        assert!(make(34,&watch).with_program(&program).is_err());
        let mut stale=make(33,&watch);
        stale.executable[0].0.inode+=1;
        assert!(stale.with_program(&program).is_err());
        let both=make(33,&watch).with_program(&program).unwrap();
        both.validate_maps(&[code.clone(),data.clone(),watch.clone()]).unwrap();
        assert!(both.validate_maps(&[code.clone(),data]).is_err());
        assert!(both.validate_maps(&[code,watch]).is_err());
    }
}
