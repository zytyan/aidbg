use super::*;

// STT_GNU_IFUNC.st_value is executable, but it has the loader's ABI. Never
// dispatch it, even as a separate call. Read the implementation selected by
// the loader in this process. Some libraries (notably libc) reference their
// own IFUNCs via IRELATIVE; exported-only IFUNCs need a bound import instead.
pub(crate) fn resolved_ifunc(pid:i32,name:&str,resolver:u64,other:Option<u64>)->Result<(u64,Option<String>)>{
    use object::{elf, Architecture, RelocationFlags};
    let process=Process::open(pid)?;
    let invalid=||error(format!("cannot verify the resolved IFUNC {name:?} in the target. No resolver or target function was called."));
    let (owner,map)=process.modules.iter()
        .find_map(|m|Some((m,m.executable_at(resolver)?))).ok_or_else(invalid)?;
    let file=image::Image::open(&process.root,owner,process.exe.as_ref())?;
    let image=file.parse()?;
    let layout=Layout::new(&image,owner)?;
    let (instance,link)=layout.for_address(map,resolver).ok_or_else(invalid)?;
    // A default-version IFUNC may coexist with a compatibility function
    // (e.g. memcpy). Require both dynamic symbols, the same image instance,
    // and exactly one default version. Do not resolve arbitrary duplicates.
    if let Some(other)=other {
        let versions=image.section_by_name(".gnu.version").ok_or_else(invalid)?.data()?;
        let mut found=BTreeSet::new();
        for sym in image.dynamic_symbols().filter(|s|s.name().ok()==Some(name) && has_elf_address(s)){
            let i=sym.index().0*2;
            let v=u16::from_le_bytes(versions.get(i..i+2).ok_or_else(invalid)?.try_into()?);
            found.insert((instance.relocate(sym.address()).ok_or_else(invalid)?,v&0x8000!=0));
        }
        if found!=BTreeSet::from([(resolver,false),(other,true)]) {return Err(invalid())}
    }
    let plt=file.imports(&image);
    let mut candidates=BTreeSet::new();
    let read=|slot:u64|->Option<u64>{
        let mut bytes=[0;8];
        if crate::trace::read_process_memory(pid,slot,&mut bytes).ok()?!=8 {return None}
        let addr=u64::from_le_bytes(bytes);
        let (actual,entry)=layout.for_address(owner.executable_at(addr)?,addr)?;
        if actual.base!=instance.base || addr==resolver || Some(addr)==other
            || (cfg!(target_arch="aarch64") && addr%4!=0)
            || plt.plt.iter().any(|&(base,size)|entry>=base && entry-base<size) {return None}
        Some(addr)
    };
    for (offset,reloc) in image.dynamic_relocations().into_iter().flatten().take(100_000){
        let RelocationFlags::Elf{r_type}=reloc.flags() else{continue};
        if matches!((image.architecture(),r_type),
            (Architecture::X86_64,elf::R_X86_64_IRELATIVE)|(Architecture::Aarch64,elf::R_AARCH64_IRELATIVE))
            && reloc.addend() as u64==link {
            let slot=layout.runtime(instance,offset,owner,&process.anonymous).ok_or_else(invalid)?;
            candidates.insert(read(slot).ok_or_else(invalid)?);
        }
    }
    if candidates.is_empty() && other.is_none() {
        for m in &process.modules {
            let Ok(importer)=image::Image::open(&process.root,m,process.exe.as_ref()) else{continue};
            let Ok(obj)=importer.parse() else{continue};
            let imports=importer.imports(&obj);
            let Ok(relocations)=Layout::new(&obj,m) else{continue};
            for (&offset,symbol) in &imports.slots {
                if symbol!=name {continue}
                for &base in &relocations.instances {
                    if let Some(entry)=relocations.runtime(base,offset,m,&process.anonymous).and_then(read){
                        candidates.insert(entry);
                    }
                }
            }
        }
    }
    if candidates.len()!=1 {return Err(invalid())}
    let addr=candidates.pop_first().unwrap();
    // The resolver's DWARF type (often a function returning a function
    // pointer) is not the implementation's ABI. Keep an implementation name
    // only when it is uniquely identifiable in this image.
    let mut names=BTreeSet::new();
    for s in image.dynamic_symbols().chain(image.symbols()) {
        if instance.relocate(s.address())!=Some(addr){continue}
        if matches!(s.flags(),SymbolFlags::Elf{st_info,..} if st_info.0&15==elf::STT_GNU_IFUNC.0) {
            return Err(invalid())
        }
        if s.kind()==SymbolKind::Text && s.is_definition() && let Ok(n)=s.name() && !n.is_empty(){
            names.insert(n);
        }
    }
    Ok((addr,(names.len()==1).then(||names.first().unwrap().to_string())))
}

pub(crate) fn runtime_imports(pid: i32, pc: u64) -> Option<RuntimeImports> {
    let process = Process::open(pid).ok()?;
    let module_index = process
        .modules
        .iter()
        .position(|module| module.executable_at(pc).is_some())?;
    let module = &process.modules[module_index];
    let map = module.executable_at(pc)?;
    let file = image::Image::open(&process.root, module, process.exe.as_ref()).ok()?;
    let image = file.parse().ok()?;
    let layout = Layout::new(&image, module).ok()?;
    let (instance, _) = layout.for_address(map, pc)?;
    let elf = file.imports(&image);
    if elf.slots.is_empty() {
        return None;
    }
    let plt = elf
        .plt
        .iter()
        .filter_map(|&(address, size)| {
            let start = layout.runtime(instance, address, module, &process.anonymous)?;
            Some(start..start.checked_add(size)?)
        })
        .collect();
    Some(RuntimeImports {
        elf,
        process,
        pid,
        module_index,
        instance,
        layout,
        plt,
    })
}

pub(super) fn elf_imports(image: &object::File<'_>, bytes: &[u8]) -> ElfImports {
    use object::{ObjectSymbolTable, RelocationFlags, RelocationTarget};
    let architecture = image.architecture();
    let mut requested = BTreeMap::new();
    if let Some(table) = image.dynamic_symbol_table() {
        for (address, relocation) in image
            .dynamic_relocations()
            .into_iter()
            .flatten()
            .take(100_000)
        {
            if let (RelocationFlags::Elf { r_type }, RelocationTarget::Symbol(index)) =
                (relocation.flags(), relocation.target())
                && import_relocation(architecture, r_type)
                && let Ok(symbol) = table.symbol_by_index(index)
                && let Ok(name) = symbol.name()
                && !name.is_empty()
            {
                requested.insert(address, name.to_owned());
            }
        }
    }
    if requested.is_empty() {
        requested = dynamic_segment_imports(bytes, architecture).unwrap_or_default();
    }
    let plt = [".plt", ".plt.sec", ".plt.got", ".iplt"]
        .into_iter()
        .filter_map(|name| {
            let section = image.section_by_name(name)?;
            Some((section.address(), section.size()))
        })
        .collect();
    ElfImports {
        slots: requested,
        plt,
    }
}

pub(super) fn import_relocation(
    architecture: object::Architecture,
    kind: object::elf::RelocationType,
) -> bool {
    use object::elf::*;
    match architecture {
        object::Architecture::X86_64 => matches!(kind, R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT),
        object::Architecture::Aarch64 => matches!(kind, R_AARCH64_JUMP_SLOT | R_AARCH64_GLOB_DAT),
        _ => false,
    }
}

// Section headers may be absent. Use the file-backed PT_LOAD segments to
// interpret the relocation and symbol addresses from PT_DYNAMIC.
pub(super) fn dynamic_segment_imports(
    bytes: &[u8],
    architecture: object::Architecture,
) -> Option<BTreeMap<u64, String>> {
    use object::{
        elf::*,
        read::elf::{Dyn, ElfFile64, ProgramHeader, Rel, Rela, Sym},
    };
    let image = ElfFile64::<object::Endianness>::parse(bytes).ok()?;
    let endian = image.endian();
    let segments = image.elf_program_headers();
    let dynamic = segments
        .iter()
        .find_map(|segment| segment.dynamic(endian, bytes).ok().flatten())?;
    let mut tags = BTreeMap::new();
    for entry in dynamic.iter().take(4096) {
        let tag = entry.d_tag(endian);
        if tag == DT_NULL {
            break;
        }
        tags.entry(tag).or_insert_with(|| entry.d_val(endian));
    }
    let segment_data = |address, size| {
        segments
            .iter()
            .filter(|segment| segment.p_type(endian) == PT_LOAD)
            .find_map(|segment| {
                segment
                    .data_range(endian, bytes, address, size)
                    .ok()
                    .flatten()
            })
    };
    let strings = segment_data(*tags.get(&DT_STRTAB)?, *tags.get(&DT_STRSZ)?)?;
    let symbols = *tags.get(&DT_SYMTAB)?;
    let symbol_size = size_of::<Sym64<object::Endianness>>() as u64;
    if tags.get(&DT_SYMENT) != Some(&symbol_size) {
        return None;
    }
    let mut found = BTreeMap::new();
    let mut add = |address, kind, index: u32| -> Option<()> {
        if !import_relocation(architecture, kind) || index == 0 {
            return None;
        }
        let symbol = segment_data(
            symbols.checked_add(u64::from(index).checked_mul(symbol_size)?)?,
            symbol_size,
        )?;
        let (symbol, _) = object::pod::from_bytes::<Sym64<object::Endianness>>(symbol).ok()?;
        let name = strings.get(symbol.st_name(endian) as usize..)?;
        let end = name.iter().take(4096).position(|&byte| byte == 0)?;
        let name = std::str::from_utf8(&name[..end]).ok()?;
        if !name.is_empty() {
            found.insert(address, name.to_owned());
        }
        Some(())
    };
    let jump_kind = tags.get(&DT_PLTREL).copied();
    for (address_tag, size_tag, rela) in [
        (DT_RELA, DT_RELASZ, true),
        (DT_REL, DT_RELSZ, false),
        (DT_JMPREL, DT_PLTRELSZ, jump_kind == Some(DT_RELA.0 as u64)),
    ] {
        if address_tag == DT_JMPREL
            && !matches!(jump_kind, Some(kind) if kind == DT_REL.0 as u64 || kind == DT_RELA.0 as u64)
        {
            continue;
        }
        let Some((&address, &size)) = tags.get(&address_tag).zip(tags.get(&size_tag)) else {
            continue;
        };
        let Some(entries) = segment_data(address, size) else {
            continue;
        };
        if rela {
            for bytes in entries
                .as_chunks::<{ size_of::<Rela64<object::Endianness>>() }>()
                .0
                .iter()
                .take(100_000)
            {
                if let Ok((entry, _)) = object::pod::from_bytes::<Rela64<object::Endianness>>(bytes)
                {
                    add(
                        entry.r_offset(endian),
                        entry.r_type(endian, false),
                        entry.r_sym(endian, false),
                    );
                }
            }
        } else {
            for bytes in entries
                .as_chunks::<{ size_of::<Rel64<object::Endianness>>() }>()
                .0
                .iter()
                .take(100_000)
            {
                if let Ok((entry, _)) = object::pod::from_bytes::<Rel64<object::Endianness>>(bytes)
                {
                    add(
                        entry.r_offset(endian),
                        entry.r_type(endian),
                        entry.r_sym(endian),
                    );
                }
            }
        }
    }
    Some(found)
}
