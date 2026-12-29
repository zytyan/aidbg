use crate::modules::{self, Backing, Layout, Mapping, Module, ModuleIdentity, id_hex, signed_hex};
use crate::procfs::Status;
use crate::rpc::SymbolMatch;
use crate::{Result, error, hex};
use gimli::{ColumnType, DwarfSections, EndianSlice, LittleEndian};
use nix::libc;
use object::ObjectSegment;
use object::{Object, ObjectSection, ObjectSymbol, SymbolFlags, SymbolKind};
use serde::Serialize;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

mod image;

/// Reuse the same validated file contents as symbol and variable queries.
/// Layout and register state remain local to the current address space.
pub(crate) fn unwind_bytes(root:&Path,module:&Module,exe:Option<&fs::Metadata>,limit:u64)->Result<Arc<Vec<u8>>> {
    Ok(image::Image::open_limited(root,module,exe,limit)?.bytes)
}
pub(crate) mod index;
pub(crate) mod inspect;
mod overrides;
pub(crate) mod script_page;
pub use inspect::{Report as InspectReport, inspect};
pub use overrides::{Overrides, Rule as OverrideRule};

const IMAGE_LIMIT: u64 = 128 * 1024 * 1024;
pub(crate) const DEBUG_LIMIT: u64 = 256 * 1024 * 1024;
const MAX_RESULTS: u32 = 4096;

struct Process {
    _dir: File,
    root: PathBuf,
    exe: Option<fs::Metadata>,
    modules: Vec<Module>,
    anonymous: Vec<Mapping>,
}

impl Process {
    fn open(pid: i32) -> Result<Self> {
        let dir = File::open(format!("/proc/{pid}"))?;
        let root = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        if Status::read(&root)?.field("Tgid") != Some(&pid.to_string()) {
            return Err(error("pass the process ID (thread-group leader)"));
        }
        let space = modules::address_space(&root)?;
        let exe = fs::metadata(root.join("exe")).ok();
        Ok(Self {
            _dir: dir,
            root,
            exe,
            modules: space.modules,
            anonymous: space.anonymous,
        })
    }
}

pub(crate) use debug_file::path_matches;

pub(crate) use debug_file::matches_module_path;

use debug_file::module_matches;

pub(crate) use debug_file::may_be_build_id;

pub(crate) struct DebugFile {
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    symbols: index::Identity,
}

pub(crate) use debug_file::installed_debug_symbols;

pub(crate) use debug_file::debuglink_paths;

pub(crate) use debug_file::external_debug;

pub(crate) use debug_file::find_external_debug;

pub(crate) type ParsedDebug<'data, R> = (&'data Path, object::File<'data, R>);

pub(crate) use debug_file::debug_candidates;

impl DebugFile {
    fn discover(root: &Path, module: &Module, obj: &object::File<'_>) -> Option<Self> {
        let (path, bytes) = external_debug(root, module, obj)?;
        Some(Self {
            path,
            bytes,
            symbols: index::Identity::default(),
        })
    }

    pub(crate) fn parse(&self) -> Option<object::File<'_>> {
        object::File::parse(&*self.bytes).ok()
    }

    fn parsed(&self) -> Option<ParsedDebug<'_, &[u8]>> {
        Some((&self.path, self.parse()?))
    }

    fn display_path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Source {
    table: &'static str,
    debug_file: Option<String>,
}

#[derive(Clone, Serialize)]
struct Symbol {
    #[serde(flatten)]
    names: crate::cpp_names::Names,
    name: String,
    elf_address: String,
    size: u64,
    kind: String,
    binding: &'static str,
    visibility: &'static str,
    elf_type: u8,
    sources: Vec<Source>,
}

#[derive(Clone, Serialize)]
struct Match {
    module: ModuleIdentity,
    instance: String,
    load_bias: String,
    runtime_address: String,
    module_offset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol_override: Option<OverrideRule>,
    #[serde(flatten)]
    symbol: Symbol,
}

use search::symbol_record;

use search::has_elf_address;

use search::symbol_entries;

use search::insert_symbol;

pub(crate) enum Matcher<'a> {
    Exact(&'a str),
    Glob(glob::Pattern),
    Regex(regex::Regex, Option<&'static str>),
    CppSignature(&'a str),
    CppName(&'a str),
}

impl<'a> Matcher<'a> {
    pub(crate) fn new(mode: SymbolMatch, pattern: &'a str) -> Result<Self> {
        if pattern.is_empty() || pattern.len() > 1024 {
            return Err(error("symbol pattern must contain 1–1024 bytes"));
        }
        Ok(match mode {
            SymbolMatch::Exact => Self::Exact(pattern),
            SymbolMatch::Glob => Self::Glob(glob::Pattern::new(pattern)?),
            SymbolMatch::Regex | SymbolMatch::RegexText | SymbolMatch::RegexData => Self::Regex(
                regex::RegexBuilder::new(pattern)
                    .size_limit(1024 * 1024)
                    .build()?,
                match mode {
                    SymbolMatch::RegexText => Some("text"),
                    SymbolMatch::RegexData => Some("data"),
                    _ => None,
                },
            ),
            SymbolMatch::CppSignature => Self::CppSignature(pattern),
            SymbolMatch::CppName => Self::CppName(pattern),
        })
    }

    pub(crate) fn accepts_kind(&self, kind: &str) -> bool {
        !matches!(self,Self::Regex(_,Some(wanted)) if *wanted!=kind)
    }
    fn indexed(&self) -> bool {
        matches!(
            self,
            Self::Exact(_) | Self::CppSignature(_) | Self::CppName(_)
        )
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(pattern) => name == *pattern,
            Self::Glob(pattern) => pattern.matches(name),
            Self::Regex(pattern, _) => pattern.is_match(name),
            Self::CppSignature(pattern) => crate::cpp_names::matches_lookup(name, pattern, true),
            Self::CppName(pattern) => crate::cpp_names::matches_lookup(name, pattern, false),
        }
    }
}

pub(crate) use search::validate_search;

pub(crate) use search::search_core;

#[derive(Serialize)]
struct SearchIssue {
    module: ModuleIdentity,
    error: String,
}

#[derive(Default, Serialize)]
pub struct Search {
    matches: Vec<Match>,
    truncated: bool,
    issues: Vec<SearchIssue>,
}

impl Search {
    pub(crate) fn merge(&mut self, other: Self, limit: usize) {
        let available = limit - self.matches.len();
        self.truncated |= other.truncated || other.matches.len() > available;
        self.matches
            .extend(other.matches.into_iter().take(available));
        self.issues.extend(other.issues);
    }
}

pub use search::search;

pub(crate) const NAME_MATCH_MODES: [SymbolMatch; 3] = [
    SymbolMatch::Exact,
    SymbolMatch::CppSignature,
    SymbolMatch::CppName,
];

pub(crate) use search::search_name;

pub(crate) struct BreakpointSite {
    pub address: u64,
    backing: Backing,
    file_offset: u64,
}

impl BreakpointSite {
    pub fn still_mapped(&self, root: &Path) -> Result<bool> {
        Ok(modules::read(root)?.iter().any(|module| {
            module.backing == self.backing
                && module
                    .executable_at(self.address)
                    .is_some_and(|map| map.file_offset(self.address) == Some(self.file_offset))
        }))
    }
}

pub(crate) use search::unique_breakpoint_location;

#[derive(Clone, Serialize)]
pub(crate) struct Line {
    pub(crate) file: PathBuf,
    pub(crate) line: Option<u64>,
    pub(crate) column: Option<u64>,
    pub(crate) source: Option<String>,
}

pub(crate) use search::missing_debug_sections;

pub(crate) use search::stripped_issue;

pub(crate) use line::dwarf_line;

pub(crate) use line::dwarf_inline_frames;

type LineReader<'a> = EndianSlice<'a, LittleEndian>;

use line::source_path;

pub(crate) use line::source_addresses;

pub(crate) use line::dwarf_source_addresses;

pub(crate) use line::breakpoint_line;

pub(crate) use line::line_for_pc;

#[derive(Serialize)]
pub struct ResolvedAddress {
    runtime_address: String,
    module: Option<ModuleIdentity>,
    instance: Option<String>,
    elf_address: Option<String>,
    module_offset: Option<String>,
    file_offset: Option<String>,
    display: Option<String>,
    symbol: Option<Symbol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol_override: Option<OverrideRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_symbol: Option<Symbol>,
    #[serde(skip)]
    preceding_symbol: Option<Symbol>,
    #[serde(skip)]
    section: Option<String>,
    pub(crate) source_line: Option<Line>,
    issues: Vec<String>,
}

impl ResolvedAddress {
    pub(crate) fn storage_location(&self) -> Option<api::Location> {
        Some(api::Location {
            build_id: self.module.as_ref()?.build_id.clone()?,
            offset: Some(aidbg_model::VAddr::parse_hex_or_dec(self.module_offset.as_ref()?).ok()?),
            instance: Some(aidbg_model::VAddr::parse_hex_or_dec(self.instance.as_ref()?).ok()?),
            symbol: None,
        })
    }
}

pub(crate) use resolve::resolve_module_offset;

pub(crate) use resolve::symbol_module_offset;

impl ResolvedAddress {
    pub(crate) fn symbol_location(&self) -> Option<serde_json::Value> {
        let symbol = self.symbol.as_ref()?;
        let parse = |address: &str| u64::from_str_radix(address.trim_start_matches("0x"), 16).ok();
        let offset =
            parse(self.elf_address.as_deref()?)?.checked_sub(parse(&symbol.elf_address)?)?;
        Some(
            serde_json::to_value(SymbolLocation {
                address: &self.runtime_address,
                name: &symbol.name,
                offset,
                display: &self.display,
                module: &self.module,
            })
            .expect("serializable SymbolLocation"),
        )
    }

    pub(crate) fn symbol_at(&self) -> Option<crate::script::session::target::api::AddressMatch> {
        use crate::script::session::target::api::{AddressMatch, ModuleOnly};
        use aidbg_model::{ModulePath, SymbolMatch, VAddr};
        let parse = |s: &str| VAddr::parse_hex_or_dec(s).ok();
        let address = parse(&self.runtime_address)?;
        let module = self.module.as_ref().map(|m| ModulePath {
            path: m.path.clone(),
        });
        let Some(sym) = self.symbol.as_ref().or(self.preceding_symbol.as_ref()) else {
            return Some(AddressMatch::Module {
                address,
                module: module?,
                offset: self.module_offset.as_deref().and_then(parse),
                r#match: ModuleOnly::Module,
            });
        };
        let offset = parse(self.elf_address.as_deref()?)?
            .0
            .checked_sub(parse(&sym.elf_address)?.0)?;
        Some(AddressMatch::Symbol(SymbolMatch {
            name: sym.name.clone(),
            address: VAddr(address.0.checked_sub(offset)?),
            offset: Some(VAddr(offset)),
            demangled_name: sym.names.demangled_name.clone(),
            module,
            kind: Some(sym.kind.clone()),
            section: self.section.clone(),
            size: i64::try_from(sym.size).ok()?.try_into().ok(),
            r#match: Some(
                if self.symbol.is_none() {
                    "nearest"
                } else if offset == 0 {
                    "exact"
                } else {
                    "within"
                }
                .into(),
            ),
        }))
    }

    pub(crate) fn reference_site(self) -> (Option<String>, Option<Line>) {
        (
            self.symbol
                .map(|s| s.names.demangled_name.unwrap_or(s.names.display_name)),
            self.source_line,
        )
    }
}

pub use resolve::resolve;

pub(crate) use resolve::image_symbol_match;

pub(crate) use resolve::symbol_at;

pub(crate) struct ExactTextSymbol {
    pub name: String,
    pub module: String,
    pub module_offset: String,
}

use resolve::resolve_in_process;

pub(crate) struct RuntimeImports {
    elf: Arc<ElfImports>,
    process: Process,
    pid: i32,
    module_index: usize,
    instance: modules::Instance,
    layout: Layout,
    plt: Vec<std::ops::Range<u64>>,
}

impl RuntimeImports {
    pub fn is_plt(&self, address: u64) -> bool {
        self.plt.iter().any(|range| range.contains(&address))
    }

    pub fn requested(&self, address: u64) -> Option<&str> {
        let link = self.instance.unrelocate(address)?;
        let name = self.elf.slots.get(&link)?;
        let module = &self.process.modules[self.module_index];
        (self
            .layout
            .runtime(self.instance, link, module, &self.process.anonymous)?
            == address)
            .then_some(name.as_str())
    }

    pub fn bound_symbol(&self, address: u64) -> Result<Option<ExactTextSymbol>> {
        if !self
            .process
            .modules
            .iter()
            .any(|module| module.executable_at(address).is_some())
        {
            return Ok(None);
        }
        let resolved = resolve_in_process(&self.process, self.pid, address, &[], true)?;
        let (Some(symbol), Some(module), Some(module_offset)) =
            (resolved.symbol, resolved.module, resolved.module_offset)
        else {
            return Ok(None);
        };
        if symbol.kind != "text"
            || resolved.elf_address.as_deref() != Some(symbol.elf_address.as_str())
        {
            return Ok(None);
        }
        Ok(Some(ExactTextSymbol {
            name: symbol.name,
            module: module.path,
            module_offset,
        }))
    }
}

pub(crate) use imports::{runtime_imports, resolved_ifunc};

struct ElfImports {
    slots: BTreeMap<u64, String>,
    plt: Vec<(u64, u64)>,
}

use imports::elf_imports;

pub(crate) fn code_start(root: &Path, address: u64) -> Option<u64> {
    let exe = fs::metadata(root.join("exe")).ok();
    let modules = modules::read(root).ok()?;
    let (module, map) = modules
        .iter()
        .find_map(|m| m.executable_at(address).map(|map| (m, map)))?;
    let bytes = image::Image::open(root, module, exe.as_ref()).ok()?;
    let image = bytes.parse().ok()?;
    let layout = Layout::new(&image, module).ok()?;
    let (instance, link) = layout.for_address(map, address)?;
    let find = |obj: &object::File<'_>| {
        obj.symbols()
            .chain(obj.dynamic_symbols())
            .filter(|sym| sym.kind() == SymbolKind::Text && has_elf_address(sym))
            .filter(|sym| {
                link.checked_sub(sym.address())
                    .is_some_and(|delta| delta < sym.size().max(1))
            })
            .map(|sym| sym.address())
            .max()
    };
    let entry = find(&image).or_else(|| {
        let debug = bytes.debug(root, module, &image)?;
        find(&debug.parse()?)
    })?;
    let runtime = instance.relocate(entry)?;
    map.contains(runtime).then_some(runtime)
}

#[derive(serde::Serialize)]
struct SymbolLocation<'a> {
    address: &'a str,
    name: &'a str,
    offset: u64,
    display: &'a Option<String>,
    module: &'a Option<ModuleIdentity>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_and_verifies_build_id_debug_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        // The Rust test executable itself may be stripped or lack a build ID
        // (for example with Zig's musl linker). Give the fixture both explicitly.
        let path = root.path().join("module.so");
        let source = root.path().join("module.c");
        fs::write(&source, "int build_id_fixture;\n")?;
        let status = std::process::Command::new("cc")
            .args([
                "-g",
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-Wl,--build-id=sha1",
                "-o",
            ])
            .arg(&path)
            .arg(source)
            .status()?;
        assert!(status.success(), "failed to compile the build-ID fixture");
        let bytes = fs::read(&path)?;
        let image = object::File::parse(&*bytes)?;
        let id = image
            .build_id()?
            .ok_or_else(|| error("test fixture lacks a build ID"))?;
        let hex = id_hex(id);
        let candidate = PathBuf::from(format!(
            "usr/lib/debug/.build-id/{}/{}.debug",
            &hex[..2],
            &hex[2..]
        ));
        let file = root.path().join("root").join(&candidate);
        fs::create_dir_all(file.parent().expect("debug file directory"))?;

        let note = image
            .section_by_name(".note.gnu.build-id")
            .expect("GNU build ID note");
        let (offset, _) = note.file_range().expect("build ID note file offset");
        let position = note
            .data()?
            .windows(id.len())
            .position(|window| window == id)
            .expect("build ID in GNU note");
        let discover = || {
            find_external_debug(
                Some(&root.path().join("root")),
                &path,
                &image,
                bytes.len() as u64,
            )
        };
        let mut mismatch = bytes.clone();
        mismatch[usize::try_from(offset)? + position] ^= 1;
        fs::write(&file, &mismatch)?;
        assert!(discover().is_none());
        drop(mismatch);

        fs::write(&file, &bytes)?;
        let (found_path, found) =
            discover().ok_or_else(|| error("verified debug file was not discovered"))?;
        assert_eq!(found_path, Path::new("/").join(candidate));
        assert_eq!(object::File::parse(&*found)?.build_id()?, Some(id));
        Ok(())
    }
}

mod debug_file;

mod search;

mod line;

mod resolve;

mod imports;

use crate::script::session::target::api;
impl Search {
    /// Separate debug files expose the interpreter's own private memcpy,
    /// strlen, etc. They cannot satisfy an external C call. Never drop a
    /// user module's local, or choose between multiple exported definitions.
    pub(crate) fn omit_loader_locals(&mut self,root:&Path) {
        if self.truncated || self.matches.len()<2
            || !self.matches.iter().any(|m|m.symbol.binding=="local")
            || !self.matches.iter().any(|m|m.symbol.kind=="text"
                && matches!(m.symbol.binding,"global"|"weak")
                && matches!(m.symbol.visibility,"default"|"protected")
                && m.symbol.sources.iter().any(|s|s.table==".dynsym")) {return}
        let Ok(auxv)=fs::read(root.join("auxv")) else{return};
        let base=crate::procfs::aux_value(&auxv,libc::AT_BASE);
        if base==0 {return}
        let loader=hex(base);
        self.matches.retain(|m|m.symbol.binding!="local" || m.load_bias!=loader);
    }

    pub(crate) fn into_rows(self) -> Result<Vec<api::SymbolInfo>> {
        self.matches
            .into_iter()
            .map(|m| {
                let mut row=api::SymbolInfo::new(
                    m.symbol.name,
                    aidbg_model::VAddr::parse_hex_or_dec(&m.runtime_address)?,
                    m.symbol.size,
                    m.module.path,
                    Some(m.symbol.kind),
                    m.symbol.names.demangled_name,
                )?;
                row.ifunc=m.symbol.elf_type==object::elf::STT_GNU_IFUNC.0;
                Ok(row)
            })
            .collect()
    }
}
