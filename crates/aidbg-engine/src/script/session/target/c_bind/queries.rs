//! The C checker has a file-backed snapshot, never a GDB session. These
//! queries have no current thread, value history, target execution or writes.
use super::*;
use std::fmt::Write;

const VALUE_HELP:&str=r#"For values in a hit use C expressions, aidbg_reg("pc") or aidbg_gdb("p/x $pc"). In aidbg_watchpoint use aidbg_watch_info()->before, ->after and ->pc. Use the separate gdb tool for x and general print expressions."#;

fn words(s:&str)->(&str,&str) {
    let s=s.trim();
    s.split_once(char::is_whitespace).map_or((s,""),|(a,b)|(a,b.trim()))
}

impl CResolver<'_> {
    pub fn prepare_query(&mut self,query:&str,namespace:&cdef::Namespace)->Result<String>{
        let mut output=String::new();
        let mut count=0;
        for part in query.split([';','\n']).map(str::trim).filter(|p|!p.is_empty()){
            count+=1;
            if count>16{return Err(error("use at most 16 metadata queries per aidbg_gdb call"))}
            let (cmd,arg)=words(part);
            let (sub,rest)=words(arg);
            let more="Try aidbg_gdb(\"ptype /o Packet\"), \"whatis work\", \"info scope work\", \"info types REGEX\", \"info functions REGEX\", \"info variables REGEX\", \"info address NAME\", \"info symbol 0xPC\" or \"info line FILE:LINE\". Use C for values and the separate gdb tool for other commands.";
            match cmd {
                "show" if arg=="architecture"=>{
                    let machine=match self.source{
                        TypeSource::Live{..}=>regs::ARCH,
                        TypeSource::Core(core)=>core.arch_name(),
                        TypeSource::File(_)=>return Err(error("show architecture requires a process or core")),
                    };
                    let arch=match machine {
                        "aarch64"=>aidbg_model::Arch::Aarch64,
                        "x86_64"=>aidbg_model::Arch::X86_64,
                        _=>return Err(error("unknown target architecture")),
                    };
                    writeln!(output,"The target architecture is \"{}\".",arch.gdb_name())?;
                }
                "p"|"print"|"x" if !arg.is_empty()=>return Err(error(VALUE_HELP)),
                other if other.starts_with("x/") || other.starts_with("p/")=>return Err(error(VALUE_HELP)),
                "ptype"|"ptype/o"|"whatis" if !arg.is_empty()=>{
                    let name=if cmd=="ptype" && sub=="/o"{rest}else{arg};
                    let text=expression::prepared_type(self.source,namespace,name,cmd!="whatis")?;
                    writeln!(output,"type = {text}")?;
                }
                "info"|"i"=>match sub {
                    "types"=>{
                        let rows=self.source.matching_type_names(&regex::Regex::new(rest)?,129)?;
                        for row in rows.iter().take(128){writeln!(output,"{row}")?;}
                        if rows.len()>128 {output.push_str("Showing 128 types. Narrow the regex.\n")}
                        if rows.is_empty(){output.push_str("No matching types.\n")}
                    }
                    "functions"|"variables"=>{
                        let mode=if sub=="functions"{SymbolMatch::RegexText}else{SymbolMatch::RegexData};
                        let rows=self.lookup()?.rows(rest,mode,None,129)?;
                        for row in rows.iter().take(128) {
                            writeln!(output,"0x{:x}  {}  {}",row.address.0,row.demangled_name.as_ref().unwrap_or(&row.name),row.module.as_deref().unwrap_or(""))?;
                        }
                        if rows.len()>128 {writeln!(output,"Showing 128 {sub}. Narrow the regex.")?}
                        if rows.is_empty(){writeln!(output,"No matching {sub}.")?}
                    }
                    "address" if !rest.is_empty()=>{
                        let row=self.lookup()?.unique(rest)?.ok_or_else(||error(format!("no symbol {rest:?}")))?;
                        writeln!(output,"{} at 0x{:x}  {}  {}",row.name,row.address.0,row.kind.as_deref().unwrap_or(""),row.module.as_deref().unwrap_or(""))?;
                    }
                    "symbol" if !rest.is_empty()=>{
                        let address=aidbg_model::VAddr::parse_hex_or_dec(rest.trim_start_matches('*'))?.0;
                        let found=match self.source{
                            TypeSource::Live{pid,..}=>symbols::symbol_at(*pid,address)?,
                            TypeSource::Core(core)=>core.symbol_at(address),
                            _=>None,
                        };
                        match found{
                            Some(api::AddressMatch::Symbol(s))=>writeln!(output,"{} + {} in {}",s.demangled_name.unwrap_or(s.name),s.offset.map_or(0,|n|n.0),s.module.map_or(String::new(),|m|m.path))?,
                            Some(api::AddressMatch::Module{module,offset,..})=>writeln!(output,"{}+0x{:x}",module.path,offset.map_or(0,|n|n.0))?,
                            None=>writeln!(output,"No symbol matches 0x{address:x}.")?,
                        }
                    }
                    "scope" if !rest.is_empty()=>{
                        let pc=self.site(rest)?;
                        let image=match self.source{
                            TypeSource::Live{root,dwarf,..}=>{
                                let attached=dwarf.iter().rev().find_map(|d|Some((d.image.clone(),d.link_address(pc)?)));
                                if attached.is_some(){attached}else{symbols::inspect::code_dwarf(root,pc)?}
                            }
                            TypeSource::Core(core)=>core.code_dwarf(pc)?,
                            TypeSource::File(_)=>None,
                        };
                        writeln!(output,"Scope at {rest} (0x{pc:x})")?;
                        let scope=image.map(|(image,link)|image.lexical_scope(link)).transpose()?.flatten();
                        match scope{
                            None=>writeln!(output,"No DWARF scope information.")?,
                            Some(vars) if vars.is_empty()=>writeln!(output,"No local variables or arguments.")?,
                            Some(vars)=>for var in vars{writeln!(output,"{var}")?},
                        }
                    }
                    "line" if !rest.is_empty()=>{
                        if let Some((file,n))=rest.rsplit_once(':') && !file.ends_with(':') && let Ok(line)=n.parse::<u64>() {
                            let rows=self.source.line_sites(file,line)?;
                            if rows.is_empty(){return Err(error(format!("no executable line for {rest}")))}
                            for (n,pc) in rows{writeln!(output,"{file}:{n} at 0x{pc:x}")?}
                        }else{
                            let pc=self.site(rest)?;
                            let row=match self.source{
                                TypeSource::Live{pid,root,dwarf,start,..}=>live_source_location(*pid,root,dwarf,*start,pc)?,
                                TypeSource::Core(core)=>source_row(core.source_line(pc)?),
                                _=>None,
                            }.ok_or_else(||error(format!("no source line for 0x{pc:x}")))?;
                            writeln!(output,"{}:{} at 0x{pc:x}",row.file,row.line)?;
                        }
                    }
                    _=>return Err(error(more)),
                },
                _=>return Err(error(more)),
            }
            if output.len()>256*1024{return Err(error("query output exceeds 256 KiB. Narrow the name or regex."))}
        }
        if count==0{return Err(error("empty query. Try aidbg_gdb(\"ptype Packet\")"))}
        Ok(output)
    }
}
