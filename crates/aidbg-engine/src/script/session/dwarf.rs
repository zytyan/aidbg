use crate::{
    Result,
    elf_file::{ElfFile, ElfObject},
    error, modules,
    symbols::inspect::offline::DwarfImage,
};
use super::target::api::SymbolInfo;
use object::{ObjectSymbol, Object, ObjectSection, SectionFlags};
use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
    time::Instant,
};

const MAX_IMAGE: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct AttachedDwarf {
    pub(crate) image: DwarfImage,
    pub(crate) statics: std::sync::Arc<[SymbolInfo]>,
    regions: Vec<(Range<u64>, u64)>,
    bias: Option<u64>,
}

impl AttachedDwarf {
    pub(crate) fn load(
        path: PathBuf,
        position: Option<&super::target::api::Position>,
        infer: impl FnOnce(&ElfObject<'_>, &Path) -> Result<u64>,
    ) -> Result<Self> {
        let file = ElfFile::open(&path, Default::default())?;
        let object = file.parse()?;
        if object.format() != object::BinaryFormat::Elf
            || !object.is_64()
            || !object.is_little_endian()
            || object.architecture()
                != if crate::regs::ARCH == "x86_64" {
                    object::Architecture::X86_64
                } else {
                    object::Architecture::Aarch64
                }
        {
            return Err(error("DWARF file does not match the debugger's target ABI"));
        }
        if object.kind() == object::ObjectKind::Relocatable {
            return Err(error("attachDwarf expects a linked ELF debug image"));
        }
        let bias = match position {
            None => Some(infer(&object, &path)?),
            Some(super::target::api::Position::Bias(v)) => Some(v.0),
            Some(super::target::api::Position::Sections(sections)) if !sections.is_empty() => None,
            _ => {
                return Err(error(
                    "expected the ELF load bias or a nonempty section address map",
                ));
            }
        };
        let mut regions = Vec::new();
        if let Some(bias) = bias {
            for section in object.sections().filter(|section|
                matches!(section.flags(), SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(object::elf::SHF_EXECINSTR))
            ) {
                let start = relocate(section.address(), bias)?;
                regions.push((start..relocate(start, section.size())?, section.address()));
            }
        } else if let Some(super::target::api::Position::Sections(sections)) = position {
            for (name, start) in sections {
                let section = object
                    .section_by_name(name)
                    .filter(|section| section.size() != 0)
                    .ok_or_else(|| error(format!("missing or empty ELF section {name:?}")))?;
                let start = start.0;
                regions.push((start..relocate(start, section.size())?, section.address()));
            }
        }
        regions.sort_unstable_by_key(|(range, _)| range.start);
        if regions
            .windows(2)
            .any(|pair| pair[0].0.end > pair[1].0.start)
        {
            return Err(error("overlapping runtime ELF section addresses"));
        }
        let image = DwarfImage::load(
            &object,
            bias.unwrap_or(0),
            path,
            crate::symbols::DEBUG_LIMIT,
        )?
        .ok_or_else(|| error("stripped dwarf: missing .debug_info"))?;
        Ok(Self {
            image, statics: Default::default(),
            regions,
            bias,
        })
    }

    pub fn link_address(&self, address: u64) -> Option<u64> {
        self.regions
            .iter()
            .find(|(range, _)| range.contains(&address))
            .map(|(range, link)| link + (address - range.start))
    }

    pub fn runtime_address(&self, address: u64) -> Option<u64> {
        self.regions.iter().find_map(|(range, link)| {
            let offset = address.checked_sub(*link)?;
            (offset < range.end - range.start).then(|| range.start + offset)
        })
    }

    pub fn uniform_bias(&self) -> Option<u64> {
        self.bias
    }
}

fn relocate(address: u64, offset: u64) -> Result<u64> {
    address
        .checked_add(offset)
        .ok_or_else(|| error("ELF relocation overflows the address space"))
}

pub(crate) fn infer_bias(
    root: &Path,
    debug: &ElfObject<'_>,
    path: &Path,
    deadline: Instant,
) -> Result<(u64, Vec<SymbolInfo>)> {
    let build_id = debug.build_id()?;
    let exe = fs::metadata(root.join("exe")).ok();
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let basename = name.strip_suffix(".debug").unwrap_or(name);
    let mut candidates = Vec::new();
    let space = modules::address_space(root)?;
    let mut matched = None;
    for module in space.modules {
        if Instant::now() >= deadline {
            return Err(error("ELF module matching timed out; supply a position"));
        }
        if build_id.is_none()
            && module
                .path()
                .file_name()
                .is_none_or(|name| name != basename)
        {
            continue;
        }
        let Ok(bytes) = module.read_image(root, exe.as_ref(), MAX_IMAGE) else {
            continue;
        };
        let Ok(object) = object::File::parse(bytes.as_slice()) else {
            continue;
        };
        if build_id.is_some() && object.build_id()? != build_id {
            continue;
        }
        let Ok(layout) = modules::Layout::new(&object, &module) else {
            continue;
        };
        for instance in &layout.instances {
            candidates.push((module.path(), instance.bias));
        }
        if build_id.is_some_and(|id| !id.is_empty()) && layout.instances.len()==1 {
            matched = Some((module,layout));
        }
    }
    let bias = unique_bias(&candidates)?;
    let mut statics = Vec::new();
    // Only trust data addresses from a uniquely identified live build. A
    // basename, an explicit bias or a similar type layout cannot prove this.
    if let Some((module,layout)) = matched {
        let path = module.path().to_string_lossy().into_owned();
        for symbol in debug.symbols() {
            if !symbol.is_local() || !symbol.is_definition() || symbol.kind()!=object::SymbolKind::Data { continue }
            let Ok(name) = symbol.name() else { continue };
            if name.is_empty() { continue }
            let Some(address) = layout.runtime(layout.instances[0],symbol.address(),&module,&space.anonymous) else { continue };
            statics.push(SymbolInfo::new(name.into(),aidbg_model::VAddr(address),symbol.size(),
                path.clone(),Some("data".into()),None)?);
        }
    }
    Ok((bias,statics))
}

pub fn unique_bias(candidates: &[(PathBuf, i128)]) -> Result<u64> {
    match candidates {
        [(_, bias)] => Ok(u64::try_from(*bias)?),
        [] => Err(error("no matching ELF module; supply a position")),
        _ => Err(error(format!(
            "ambiguous ELF modules {candidates:?}; supply a position"
        ))),
    }
}
