use crate::modules::{self, Backing, Layout, Mapping, Module, ModuleIdentity, id_hex, signed_hex};
use crate::procfs::Status;
use crate::rpc::SymbolMatch;
use crate::{Diagnostic, Result, error, hex};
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
};

mod image;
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

pub(crate) fn path_matches(module: &Module, filter: &str) -> bool {
    matches_module_path(&module.path(), filter)
}

pub(crate) fn matches_module_path(path: &Path, filter: &str) -> bool {
    path == Path::new(filter) || path.file_name() == Some(OsStr::new(filter))
}

fn module_matches(module: &Module, filter: &str, build_id: Option<&[u8]>) -> bool {
    path_matches(module, filter)
        || build_id.is_some_and(|id| id_hex(id).eq_ignore_ascii_case(filter))
}

pub(crate) fn may_be_build_id(filter: &str) -> bool {
    filter.len() >= 2
        && filter.len().is_multiple_of(2)
        && filter.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) struct DebugFile {
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
    symbols: index::Identity,
}

fn debug_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(error("invalid or oversized external debug file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(error("external debug file exceeds byte limit"));
    }
    Ok(bytes)
}

pub(crate) fn installed_debug_symbols(build_id: &str) -> Option<PathBuf> {
    if build_id.len() < 4 || !build_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let (prefix, suffix) = build_id.split_at(2);
    let path = PathBuf::from(format!("/usr/lib/debug/.build-id/{prefix}/{suffix}.debug"));
    path.is_file().then_some(path)
}

pub(crate) fn debuglink_paths(path: &Path, link: &[u8]) -> Vec<PathBuf> {
    let name = Path::new(OsStr::from_bytes(link));
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    if name.file_name() != Some(name.as_os_str()) {
        return Vec::new();
    }
    let mut paths = vec![parent.join(name), parent.join(".debug").join(name)];
    if let Ok(relative) = parent.strip_prefix("/") {
        paths.push(Path::new("/usr/lib/debug").join(relative).join(name));
    }
    paths
}

pub(crate) fn external_debug(
    root: &Path,
    module: &Module,
    obj: &object::File<'_>,
) -> Option<(PathBuf, Vec<u8>)> {
    find_external_debug(Some(&root.join("root")), &module.path(), obj, DEBUG_LIMIT)
}

pub(crate) fn find_external_debug(
    target_root: Option<&Path>,
    module_path: &Path,
    obj: &object::File<'_>,
    limit: u64,
) -> Option<(PathBuf, Vec<u8>)> {
    let build_id = obj.build_id().ok().flatten();
    let candidates = debug_candidates(target_root, module_path, obj);
    for (path, crc) in candidates {
        let Ok(bytes) = debug_bytes(&path, limit) else {
            continue;
        };
        if crc.is_some_and(|expected| crc32fast::hash(&bytes) != expected) {
            continue;
        }
        let Ok(debug) = object::File::parse(&*bytes) else {
            continue;
        };
        if !modules::is_executable_module(&debug)
            || debug.architecture() != obj.architecture()
            || (debug.symbol_table().is_none() && !debug.has_debug_symbols())
        {
            continue;
        }
        let Ok(found_id) = debug.build_id() else {
            continue;
        };
        let identity_ok = match (crc, build_id, found_id) {
            (_, Some(expected), Some(found)) => expected == found,
            (Some(_), _, _) => true,
            _ => false,
        };
        if identity_ok {
            let display = target_root
                .and_then(|root| path.strip_prefix(root).ok())
                .map(|p| Path::new("/").join(p))
                .unwrap_or(path);
            return Some((display, bytes));
        }
    }
    None
}

pub(crate) type ParsedDebug<'data, R> = (&'data Path, object::File<'data, R>);

pub(crate) fn debug_candidates<'data>(
    target_root: Option<&Path>,
    module_path: &Path,
    obj: &object::File<'data, impl object::ReadRef<'data>>,
) -> Vec<(PathBuf, Option<u32>)> {
    let build_id = obj.build_id().ok().flatten();
    let debuglink = obj.gnu_debuglink().ok().flatten().filter(|(name, _)| {
        let name = Path::new(OsStr::from_bytes(name));
        name.file_name()
            .is_some_and(|basename| name.as_os_str() == basename)
    });
    let target_debug = target_root.map(|root| root.join("usr/lib/debug"));
    let host_debug = Path::new("/usr/lib/debug");
    let mut candidates = Vec::new();
    if let Some(id) = build_id.filter(|id| !id.is_empty()) {
        let id = id_hex(id);
        let relative = format!(".build-id/{}/{}.debug", &id[..2], &id[2..]);
        if let Some(target_debug) = &target_debug {
            candidates.push((target_debug.join(&relative), None));
        }
        candidates.push((host_debug.join(relative), None));
    }
    if let Some((name, crc)) = debuglink
        && let Ok(relative) = module_path.strip_prefix("/")
        && let Some(dir) = relative.parent()
    {
        let name = OsStr::from_bytes(name);
        if let Some(root) = target_root {
            candidates.push((root.join(dir).join(name), Some(crc)));
            candidates.push((root.join(dir).join(".debug").join(name), Some(crc)));
            candidates.push((root.join("usr/lib/debug").join(dir).join(name), Some(crc)));
            candidates.push((host_debug.join(dir).join(name), Some(crc)));
        } else {
            candidates.extend(
                debuglink_paths(module_path, name.as_bytes())
                    .into_iter()
                    .map(|path| (path, Some(crc))),
            );
        }
    }
    candidates
}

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

fn symbol_record(
    name: &str,
    address: u64,
    size: u64,
    kind: SymbolKind,
    flags: SymbolFlags<object::SectionIndex, object::SymbolIndex>,
    source: Source,
) -> Symbol {
    let (elf_type, binding, visibility) = match flags {
        SymbolFlags::Elf { st_info, st_other } => {
            let binding = match st_info.0 >> 4 {
                0 => "local",
                1 => "global",
                2 => "weak",
                10 => "gnu_unique",
                _ => "other",
            };
            let visibility = match st_other.0 & 3 {
                0 => "default",
                1 => "internal",
                2 => "hidden",
                _ => "protected",
            };
            (st_info.0 & 15, binding, visibility)
        }
        _ => (0, "other", "other"),
    };
    Symbol {
        names: crate::cpp_names::names(name),
        name: name.to_owned(),
        elf_address: hex(address),
        size,
        kind: format!("{kind:?}").to_ascii_lowercase(),
        binding,
        visibility,
        elf_type,
        sources: vec![source],
    }
}

fn has_elf_address<'a>(symbol: &impl ObjectSymbol<'a>) -> bool {
    symbol.is_definition()
        || (symbol.section_index().is_some()
            && matches!(symbol.flags(), SymbolFlags::Elf { st_info, .. }
                if st_info.0 & 15 == object::elf::STT_GNU_IFUNC.0))
}

fn symbol_entries<'data: 'file, 'file, R: object::ReadRef<'data> + 'file>(
    image: &'file object::File<'data, R>,
    debug: Option<&'file object::File<'data, R>>,
) -> impl Iterator<Item = (object::Symbol<'data, 'file, R>, &'static str, bool)> + 'file {
    image
        .symbols()
        .map(|s| (s, ".symtab", false))
        .chain(image.dynamic_symbols().map(|s| (s, ".dynsym", false)))
        .chain(
            debug
                .into_iter()
                .flat_map(|obj| obj.symbols().map(|s| (s, ".symtab", true))),
        )
}

fn find_symbols<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    matches: impl Fn(&str) -> bool,
    limit: usize,
) -> (BTreeMap<(u64, String, u8), Symbol>, bool) {
    let mut results: BTreeMap<_, Symbol> = BTreeMap::new();
    let debug_path = debug.map(|(path, _)| path.to_string_lossy().into_owned());
    let mut truncated = false;
    for (sym, table, external) in symbol_entries(image, debug.map(|(_, object)| object)) {
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || !matches(name) || !has_elf_address(&sym) {
            continue;
        }
        let address = sym.address();
        let row = symbol_record(
            name,
            address,
            sym.size(),
            sym.kind(),
            sym.flags(),
            Source {
                table,
                debug_file: if external { debug_path.clone() } else { None },
            },
        );
        truncated |= insert_symbol(&mut results, address, row, limit);
    }
    (results, truncated)
}

fn insert_symbol(
    results: &mut BTreeMap<(u64, String, u8), Symbol>,
    address: u64,
    row: Symbol,
    limit: usize,
) -> bool {
    let key = (address, row.name.clone(), row.elf_type);
    if let Some(existing) = results.get_mut(&key) {
        for source in row.sources {
            if !existing.sources.contains(&source) {
                existing.sources.push(source);
            }
        }
    } else if results.len() < limit {
        results.insert(key, row);
    } else {
        return true;
    }
    false
}

pub(crate) enum Matcher<'a> {
    Exact(&'a str),
    Glob(glob::Pattern),
    Regex(regex::Regex),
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
            SymbolMatch::Regex => Self::Regex(
                regex::RegexBuilder::new(pattern)
                    .size_limit(1024 * 1024)
                    .build()?,
            ),
            SymbolMatch::CppSignature => Self::CppSignature(pattern),
            SymbolMatch::CppName => Self::CppName(pattern),
        })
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
            Self::Regex(pattern) => pattern.is_match(name),
            Self::CppSignature(pattern) => crate::cpp_names::matches_lookup(name, pattern, true),
            Self::CppName(pattern) => crate::cpp_names::matches_lookup(name, pattern, false),
        }
    }
}

fn search_image<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    index: Option<&index::Index>,
    matcher: &Matcher<'_>,
    limit: usize,
) -> (BTreeMap<(u64, String, u8), Symbol>, bool) {
    match index {
        Some(index) => {
            let path = debug.map(|(path, _)| path.to_string_lossy());
            index.search(matcher, path.as_deref(), limit)
        }
        None => find_symbols(image, debug, |name| matcher.matches(name), limit),
    }
}

pub(crate) fn validate_search(request: &crate::rpc::SearchSymbolsRequest) -> Result<()> {
    if !(1..=MAX_RESULTS).contains(&request.limit.unwrap_or(256)) {
        return Err(error("symbol result limit must be in 1..=4096"));
    }
    Matcher::new(SymbolMatch::try_from(request.match_mode)?, &request.pattern)?;
    Ok(())
}

pub(crate) fn search_core<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    identities: (&index::Identity, Option<&index::Identity>),
    bias: i128,
    module: &Module,
    request: &crate::rpc::SearchSymbolsRequest,
) -> Result<Search> {
    let limit = request.limit.unwrap_or(256);
    let mode = SymbolMatch::try_from(request.match_mode)?;
    let matcher = Matcher::new(mode, &request.pattern)?;
    let mut result = Search {
        matches: Vec::new(),
        truncated: false,
        issues: Vec::new(),
    };
    let build_id = image.build_id()?;
    if request
        .module
        .as_deref()
        .is_some_and(|filter| !module_matches(module, filter, build_id))
    {
        return Ok(result);
    }
    let index = matcher
        .indexed()
        .then(|| {
            index::get(
                identities.0,
                identities.1,
                image,
                debug.map(|(_, object)| object),
            )
        })
        .flatten();
    let (symbols, truncated) =
        search_image(image, debug, index.as_deref(), &matcher, limit as usize);
    let base = image
        .segments()
        .map(|segment| segment.address())
        .min()
        .unwrap_or(0);
    let identity = module.identity(build_id);
    result.truncated = truncated;
    result
        .matches
        .extend(symbols.into_iter().filter_map(|((link, _, _), symbol)| {
            let runtime = u64::try_from(bias + i128::from(link)).ok()?;
            Some(Match {
                module: identity.clone(),
                instance: hex(u64::try_from(bias + i128::from(base)).ok()?),
                load_bias: signed_hex(bias),
                runtime_address: hex(runtime),
                module_offset: hex(link.checked_sub(base)?),
                symbol,
                symbol_override: None,
            })
        }));
    Ok(result)
}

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

pub fn search(
    pid: i32,
    pattern: &str,
    mode: SymbolMatch,
    filter: Option<&str>,
    limit: u32,
    overrides: &[OverrideRule],
) -> Result<Search> {
    let matcher = Matcher::new(mode, pattern)?;
    let [result] = search_loaded(pid, [matcher], filter, limit, overrides)?;
    Ok(result)
}

pub(crate) const NAME_MATCH_MODES: [SymbolMatch; 3] = [
    SymbolMatch::Exact,
    SymbolMatch::CppSignature,
    SymbolMatch::CppName,
];

pub(crate) fn search_name(
    pid: i32,
    name: &str,
    filter: Option<&str>,
    limit: u32,
) -> Result<[Search; 3]> {
    search_loaded(
        pid,
        [
            Matcher::new(SymbolMatch::Exact, name)?,
            Matcher::CppSignature(name),
            Matcher::CppName(name),
        ],
        filter,
        limit,
        &[],
    )
}

fn search_loaded<const N: usize>(
    pid: i32,
    matchers: [Matcher<'_>; N],
    filter: Option<&str>,
    limit: u32,
    overrides: &[OverrideRule],
) -> Result<[Search; N]> {
    if !(1..=MAX_RESULTS).contains(&limit) {
        return Err(error("symbol result limit must be in 1..=4096"));
    }
    let process = Process::open(pid)?;
    let start_ticks = crate::procfs::start_ticks(&process.root).ok();
    let mut results = std::array::from_fn::<_, N, _>(|_| Search::default());
    for module in &process.modules {
        if filter.is_some_and(|f| !path_matches(module, f) && !may_be_build_id(f)) {
            continue;
        }
        let files = match image::Image::open(&process.root, module, process.exe.as_ref()) {
            Ok(files) => files,
            Err(e) => {
                if filter.is_none_or(|f| path_matches(module, f)) {
                    results[0].issues.push(SearchIssue {
                        module: module.identity(None),
                        error: e.to_string(),
                    });
                }
                continue;
            }
        };
        let Ok(image) = files.parse() else {
            continue;
        };
        if !modules::is_executable_module(&image) {
            continue;
        }
        let build_id = image.build_id().ok().flatten();
        if filter.is_some_and(|f| !module_matches(module, f, build_id)) {
            continue;
        }
        let layout = Layout::new(&image, module)?;
        if layout.instances.is_empty() {
            results[0].issues.push(SearchIssue {
                module: module.identity(build_id),
                error: "could not match ELF load segments to executable mappings".into(),
            });
            continue;
        }
        let identity = module.identity(build_id);
        let debug_file = files.debug(&process.root, module, &image);
        let debug = debug_file.as_deref().and_then(DebugFile::parsed);
        let index = matchers
            .iter()
            .any(Matcher::indexed)
            .then(|| {
                index::get(
                    &files.symbols,
                    debug_file.as_ref().map(|file| &file.symbols),
                    &image,
                    debug.as_ref().map(|(_, object)| object),
                )
            })
            .flatten();
        for (rank, (matcher, result)) in matchers.iter().zip(&mut results).enumerate() {
            if rank > 0 && result.matches.len() == limit as usize {
                break;
            }
            let (symbols, truncated) = search_image(
                &image,
                debug.as_ref(),
                index.as_deref(),
                matcher,
                limit as usize + 1,
            );
            result.truncated |= truncated;
            'instances: for instance in &layout.instances {
                for rule in overrides.iter().filter(|rule| {
                    matcher.matches(rule.name())
                        && rule.matches(pid, start_ticks, &identity, instance.base)
                }) {
                    let Some(link) = layout.elf_base.checked_add(rule.offset()) else {
                        continue;
                    };
                    let Some(runtime) = layout.runtime(*instance, link, module, &process.anonymous)
                    else {
                        continue;
                    };
                    if result.matches.len() == limit as usize {
                        result.truncated = true;
                        if rank == 0 {
                            return Ok(results);
                        }
                        break 'instances;
                    }
                    result.matches.push(Match {
                        module: identity.clone(),
                        instance: hex(instance.base),
                        load_bias: signed_hex(instance.bias),
                        runtime_address: hex(runtime),
                        module_offset: hex(rule.offset()),
                        symbol: rule.symbol(link, module.executable_at(runtime).is_some()),
                        symbol_override: Some(rule.clone()),
                    });
                }
                for ((elf_address, _, _), symbol) in &symbols {
                    let Some(runtime) =
                        layout.runtime(*instance, *elf_address, module, &process.anonymous)
                    else {
                        continue;
                    };
                    if result.matches.len() == limit as usize {
                        result.truncated = true;
                        if rank == 0 {
                            return Ok(results);
                        }
                        break 'instances;
                    }
                    result.matches.push(Match {
                        module: identity.clone(),
                        instance: hex(instance.base),
                        load_bias: signed_hex(instance.bias),
                        runtime_address: hex(runtime),
                        module_offset: hex(elf_address - layout.elf_base),
                        symbol: symbol.clone(),
                        symbol_override: None,
                    });
                }
            }
            // A lower-priority spelling can only win if this rank has no match.
            if !result.matches.is_empty() {
                break;
            }
        }
    }
    Ok(results)
}

pub(crate) struct BreakpointSite {
    pub address: u64,
    pub size: u64,
    pub(crate) build_id: Option<String>,
    pub(crate) symbols: Vec<String>,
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

pub(crate) fn unique_breakpoint_location(
    pid: i32,
    root: &Path,
    module: Option<&str>,
    symbol: &str,
    instance: Option<u64>,
    offset: u64,
    execution: bool,
    overrides: &[OverrideRule],
) -> Result<(u64, Option<BreakpointSite>)> {
    let report = search(
        pid,
        symbol,
        SymbolMatch::Exact,
        module,
        MAX_RESULTS,
        overrides,
    )?;
    let parse = |value: &str| u64::from_str_radix(value.trim_start_matches("0x"), 16);
    let mut matches = report.matches.iter().filter(|item| {
        instance.is_none_or(|base| parse(&item.instance).ok() == Some(base))
            && (!execution || item.symbol.kind == "text")
    });
    let first = matches.next();
    if report.truncated || matches.next().is_some() {
        return Err(Diagnostic::new(
            "AMBIGUOUS_SYMBOL",
            format!("symbol {symbol} is ambiguous across loaded locations"),
            Some("Specify module or instance."),
        )
        .into());
    }
    let found = first.ok_or_else(|| {
        Diagnostic::new(
            "SYMBOL_NOT_FOUND",
            format!("symbol {symbol} is unavailable"),
            None,
        )
    })?;
    let invalid = || {
        Diagnostic::new(
            "INVALID_ARGUMENT",
            "symbol address plus offset overflows",
            None,
        )
    };
    let address = if offset == 0 {
        parse(&found.runtime_address)?
    } else {
        let offset = parse(&found.module_offset)?
            .checked_add(offset)
            .ok_or_else(invalid)?;
        resolve_module_offset(
            root,
            &found.module.path,
            offset,
            execution,
            Some(parse(&found.instance)?),
        )?
    };
    if !execution {
        return Ok((address, None));
    }
    let (backing, mapping) = modules::map_entries(root)?
        .into_iter()
        .find(|(_, mapping)| mapping.contains(address) && mapping.executable())
        .ok_or_else(|| error("symbol is outside executable mappings"))?;
    let file_offset = mapping
        .file_offset(address)
        .ok_or_else(|| error("invalid symbol mapping offset"))?;
    Ok((
        address,
        Some(BreakpointSite {
            address,
            size: found.symbol.size,
            build_id: found.module.build_id.clone(),
            symbols: vec![found.symbol.name.clone()],
            backing,
            file_offset,
        }),
    ))
}

pub(crate) fn breakpoint_site_matching(
    root: &Path,
    filter: &str,
    base: Option<u64>,
    matches: impl Fn(&str) -> bool,
) -> Result<BreakpointSite> {
    if filter.len() > 4096 {
        return Err(error("module or symbol name exceeds length limit"));
    }
    let exe = fs::metadata(root.join("exe")).ok();
    let mut found = None;
    for module in modules::read(root)? {
        if !path_matches(&module, filter) && !may_be_build_id(filter) {
            continue;
        }
        let bytes = match module.read_image(root, exe.as_ref(), IMAGE_LIMIT) {
            Ok(bytes) => bytes,
            Err(e) if path_matches(&module, filter) => return Err(e),
            Err(_) => continue,
        };
        let Ok(image) = object::File::parse(&*bytes) else {
            continue;
        };
        if !modules::is_executable_module(&image)
            || !module_matches(&module, filter, image.build_id().ok().flatten())
        {
            continue;
        }
        let layout = Layout::new(&image, &module)?;
        let debug = DebugFile::discover(root, &module, &image);
        let parsed = debug.as_ref().and_then(DebugFile::parse);
        let mut addresses = BTreeMap::<u64, (u64, Vec<String>)>::new();
        for (symbol, _, _) in symbol_entries(&image, parsed.as_ref()) {
            if symbol.kind() == SymbolKind::Text
                && has_elf_address(&symbol)
                && let Ok(name) = symbol.name()
                && matches(name)
            {
                let (size, names) = addresses.entry(symbol.address()).or_default();
                *size = (*size).max(symbol.size());
                if !names.iter().any(|existing| existing == name) {
                    names.push(name.to_owned());
                }
            }
        }
        for &instance in layout
            .instances
            .iter()
            .filter(|i| base.is_none_or(|base| i.base == base))
        {
            for (&elf_address, (size, symbols)) in &addresses {
                let Some(address) = layout.runtime(instance, elf_address, &module, &[]) else {
                    continue;
                };
                let Some(map) = module.executable_at(address) else {
                    continue;
                };
                let file_offset = map
                    .file_offset(address)
                    .ok_or_else(|| error("invalid map offset"))?;
                if found.is_some() {
                    return Err(error(
                        "ambiguous module or symbol; specify a full module path and load instance",
                    ));
                }
                found = Some(BreakpointSite {
                    address,
                    size: *size,
                    build_id: image.build_id()?.map(id_hex),
                    symbols: symbols.clone(),
                    backing: module.backing.clone(),
                    file_offset,
                });
            }
        }
    }
    found.ok_or_else(|| error("executable symbol not found in a loaded module instance"))
}

#[derive(Clone, Serialize)]
pub(crate) struct Line {
    pub(crate) file: PathBuf,
    pub(crate) line: Option<u64>,
    pub(crate) column: Option<u64>,
    source: Option<String>,
}

pub(crate) fn missing_debug_sections<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&object::File<'data, R>>,
) -> Vec<&'static str> {
    [".symtab", ".debug_info", ".debug_line"]
        .into_iter()
        .filter(|name| {
            let present = |object: &object::File<'data, R>| {
                object
                    .section_by_name(name)
                    .is_some_and(|section| section.size() > 0)
            };
            !present(image) && debug.is_none_or(|object| !present(object))
        })
        .collect()
}

pub(crate) fn stripped_issue(section: &str) -> String {
    let kind = if section == ".symtab" {
        "symtab"
    } else {
        "dwarf"
    };
    format!("stripped {kind}: missing {section}")
}

fn line_sections<'a, R: object::ReadRef<'a>>(
    obj: &object::File<'a, R>,
) -> Result<DwarfSections<Cow<'a, [u8]>>> {
    let mut total = 0;
    DwarfSections::load(|id: gimli::SectionId| -> Result<_> {
        let Some(section) = obj.section_by_name(id.name()) else {
            return Ok(std::borrow::Cow::Borrowed(&[][..]));
        };
        let length = section.compressed_data()?.uncompressed_size;
        if length > DEBUG_LIMIT - total {
            return Err(error("DWARF decompression exceeds byte limit"));
        }
        total += length;
        Ok(section.uncompressed_data()?)
    })
}

pub(crate) fn dwarf_line<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    pc: u64,
) -> Result<Option<Line>> {
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    line_for_pc(&dwarf, pc)
}

pub(crate) fn dwarf_inline_frames<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    pc: u64,
    deadline: std::time::Instant,
) -> Result<Vec<inspect::InlineFrame>> {
    if obj.section_by_name(".debug_info").is_none() {
        return Ok(Vec::new());
    }
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    inspect::inline_frames(&dwarf, pc, deadline)
}

type LineReader<'a> = EndianSlice<'a, LittleEndian>;

fn source_path(
    dwarf: &gimli::Dwarf<LineReader<'_>>,
    unit: &gimli::Unit<LineReader<'_>>,
    header: &gimli::LineProgramHeader<LineReader<'_>>,
    file: &gimli::FileEntry<LineReader<'_>>,
) -> Result<PathBuf> {
    let mut path = PathBuf::new();
    if let Some(dir) = &unit.comp_dir {
        path.push(dir.to_string_lossy().as_ref());
    }
    if let Some(dir) = file.directory(header) {
        path.push(dwarf.attr_string(unit, dir)?.to_string_lossy().as_ref());
    }
    path.push(
        dwarf
            .attr_string(unit, file.path_name())?
            .to_string_lossy()
            .as_ref(),
    );
    Ok(path)
}

pub(crate) fn source_addresses<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    wanted: &Path,
    line: u64,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    dwarf_source_addresses(&dwarf, wanted, line)
}

pub(crate) fn dwarf_source_addresses(
    dwarf: &gimli::Dwarf<LineReader<'_>>,
    wanted: &Path,
    line: u64,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let mut units = dwarf.units();
    let mut statements = BTreeSet::new();
    let mut declarations = BTreeSet::new();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let Some(program) = unit.line_program.clone() else {
            continue;
        };
        let header = program.header();
        let files = header
            .file_names()
            .iter()
            .enumerate()
            .filter_map(|(i, _)| {
                let index = i as u64 + u64::from(header.version() < 5);
                header.file(index).map(|file| (index, file))
            })
            .map(|(index, file)| Ok((index, source_path(dwarf, &unit, header, file)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let matches = |index: u64| files.get(&index).is_some_and(|path| path.ends_with(wanted));
        if !files.values().any(|path| path.ends_with(wanted)) {
            continue;
        }
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            if entry.tag() == gimli::DW_TAG_subprogram
                && matches!(entry.attr_value(gimli::DW_AT_decl_file), Some(gimli::AttributeValue::FileIndex(index)) if matches(index))
                && entry
                    .attr_value(gimli::DW_AT_decl_line)
                    .and_then(|value| value.udata_value())
                    == Some(line)
                && let Some(gimli::AttributeValue::Addr(address)) =
                    entry.attr_value(gimli::DW_AT_low_pc)
            {
                declarations.insert(address);
            }
        }
        let mut rows = program.rows();
        while let Some((_, row)) = rows.next_row()? {
            if !row.end_sequence()
                && row.is_stmt()
                && row.line().map(|n| n.get()) == Some(line)
                && matches(row.file_index())
            {
                statements.insert(row.address());
            }
        }
    }
    Ok((statements, declarations))
}

pub(crate) fn breakpoint_line(
    root: &Path,
    file: &Path,
    line: u64,
    filter: Option<&str>,
    base: Option<u64>,
) -> Result<BreakpointSite> {
    let unavailable = |message| -> Box<dyn std::error::Error + Send + Sync> {
        Diagnostic::new(
            "LINE_UNAVAILABLE",
            message,
            Some("Use an executable source line, a fuller path, or select a module instance."),
        )
        .into()
    };
    if file.as_os_str().len() > 4096 || filter.is_some_and(|filter| filter.len() > 4096) {
        return Err(unavailable("source path or module exceeds length limit"));
    }
    let exe = fs::metadata(root.join("exe")).ok();
    let mut statements = BTreeMap::new();
    let mut declarations = BTreeMap::new();
    for module in modules::read(root)? {
        if filter.is_some_and(|f| !path_matches(&module, f) && !may_be_build_id(f)) {
            continue;
        }
        let Ok(bytes) = module.read_image(root, exe.as_ref(), IMAGE_LIMIT) else {
            continue;
        };
        let Ok(image) = object::File::parse(&*bytes) else {
            continue;
        };
        let build_id = image.build_id()?;
        if !modules::is_executable_module(&image)
            || filter.is_some_and(|f| !module_matches(&module, f, build_id))
        {
            continue;
        }
        let layout = Layout::new(&image, &module)?;
        let debug = DebugFile::discover(root, &module, &image);
        let parsed = debug.as_ref().and_then(DebugFile::parse);
        let Ok((lines, functions)) =
            source_addresses(parsed.as_ref().unwrap_or(&image), file, line)
        else {
            continue;
        };
        for &instance in layout
            .instances
            .iter()
            .filter(|i| base.is_none_or(|base| i.base == base))
        {
            for (offsets, candidates) in
                [(&lines, &mut statements), (&functions, &mut declarations)]
            {
                for &offset in offsets {
                    let Some(address) = layout.runtime(instance, offset, &module, &[]) else {
                        continue;
                    };
                    let Some(file_offset) = module
                        .executable_at(address)
                        .and_then(|map| map.file_offset(address))
                    else {
                        continue;
                    };
                    candidates.insert(
                        address,
                        BreakpointSite {
                            address,
                            size: 0,
                            build_id: build_id.map(id_hex),
                            symbols: Vec::new(),
                            backing: module.backing.clone(),
                            file_offset,
                        },
                    );
                }
            }
        }
    }
    let candidates = if statements.is_empty() {
        declarations
    } else {
        statements
    };
    match candidates.len() {
        1 => Ok(candidates.into_values().next().unwrap()),
        0 => Err(unavailable("source line has no executable address")),
        _ => Err(unavailable(
            "source line resolves to multiple executable addresses",
        )),
    }
}

pub(crate) fn line_for_pc(
    dwarf: &gimli::Dwarf<gimli::EndianSlice<'_, LittleEndian>>,
    pc: u64,
) -> Result<Option<Line>> {
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let Some(program) = unit.line_program.clone() else {
            continue;
        };
        let mut ranges = dwarf.unit_ranges(&unit)?;
        let mut contains = false;
        let mut had_ranges = false;
        while let Some(range) = ranges.next()? {
            had_ranges = true;
            if (range.begin..range.end).contains(&pc) {
                contains = true;
                break;
            }
        }
        if had_ranges && !contains {
            continue;
        }
        let (program, sequences) = program.sequences()?;
        for sequence in sequences.iter().filter(|s| (s.start..s.end).contains(&pc)) {
            let mut rows = program.resume_from(sequence);
            let mut line = None;
            while let Some((header, row)) = rows.next_row()? {
                if row.end_sequence() || row.address() > pc {
                    break;
                }
                let Some(file) = row.file(header) else {
                    continue;
                };
                line = Some(Line {
                    file: source_path(dwarf, &unit, header, file)?,
                    line: row.line().map(|n| n.get()),
                    column: match row.column() {
                        ColumnType::LeftEdge => None,
                        ColumnType::Column(n) => Some(n.get()),
                    },
                    source: None,
                });
            }
            if line.is_some() {
                return Ok(line);
            }
        }
    }
    Ok(None)
}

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
    source_line: Option<Line>,
    issues: Vec<String>,
}

impl ResolvedAddress {
    pub(crate) fn storage_location(&self) -> Option<serde_json::Value> {
        Some(
            serde_json::json!({"buildId":self.module.as_ref()?.build_id.as_ref()?, "offset":self.module_offset.as_ref()?, "instance":self.instance.as_ref()?}),
        )
    }
}

pub(crate) fn resolve_module_offset(
    root: &Path,
    filter: &str,
    offset: u64,
    execution: bool,
    base: Option<u64>,
) -> Result<u64> {
    let exe = fs::metadata(root.join("exe")).ok();
    let space = modules::address_space(root)?;
    let mut addresses = BTreeSet::new();
    for module in &space.modules {
        if !path_matches(module, filter) && !may_be_build_id(filter) {
            continue;
        }
        let Ok(bytes) = module.read_image(root, exe.as_ref(), IMAGE_LIMIT) else {
            continue;
        };
        let Ok(image) = object::File::parse(&*bytes) else {
            continue;
        };
        if !modules::is_executable_module(&image)
            || !module_matches(module, filter, image.build_id()?)
        {
            continue;
        }
        let layout = Layout::new(&image, module)?;
        let Some(link) = layout.elf_base.checked_add(offset) else {
            continue;
        };
        for instance in layout
            .instances
            .iter()
            .copied()
            .filter(|instance| base.is_none_or(|base| instance.base == base))
        {
            if let Some(address) = layout.runtime(instance, link, module, &space.anonymous)
                && (!execution || module.executable_at(address).is_some())
            {
                addresses.insert(address);
            }
        }
    }
    if addresses.len() == 1 {
        return Ok(addresses.into_iter().next().unwrap());
    }
    Err(Diagnostic::new(
        "MODULE_OFFSET_UNAVAILABLE",
        if addresses.is_empty() {
            "Module offset is not mapped"
        } else {
            "Module offset matches multiple load instances"
        },
        Some("Use a target with one matching module instance."),
    )
    .into())
}

pub(crate) fn symbol_module_offset(
    pid: i32,
    module: &str,
    symbol: &str,
    base: Option<u64>,
    offset: u64,
) -> Result<(u64, u64)> {
    let found = search(
        pid,
        symbol,
        SymbolMatch::Exact,
        Some(module),
        MAX_RESULTS,
        &[],
    )?;
    let parse = |hex: &str| u64::from_str_radix(hex.trim_start_matches("0x"), 16);
    let sites = found
        .matches
        .iter()
        .filter_map(|item| {
            let instance = parse(&item.instance).ok()?;
            let address = parse(&item.module_offset).ok()?.checked_add(offset)?;
            base.is_none_or(|base| instance == base)
                .then_some((instance, address))
        })
        .collect::<BTreeSet<_>>();
    if found.truncated || sites.len() != 1 {
        return Err(Diagnostic::new(
            "SYMBOL_OFFSET_UNAVAILABLE",
            "Symbol and offset must identify one loaded address",
            Some("Use an exact module path or build ID and a load instance."),
        )
        .into());
    }
    Ok(sites.into_iter().next().unwrap())
}

impl ResolvedAddress {
    pub(crate) fn symbol_location(&self) -> Option<serde_json::Value> {
        let symbol = self.symbol.as_ref()?;
        let parse = |address: &str| u64::from_str_radix(address.trim_start_matches("0x"), 16).ok();
        let offset =
            parse(self.elf_address.as_deref()?)?.checked_sub(parse(&symbol.elf_address)?)?;
        Some(serde_json::json!({
            "address": self.runtime_address,
            "name": symbol.name,
            "offset": offset,
            "display": self.display,
            "module": self.module,
        }))
    }

    pub(crate) fn symbol_at(&self) -> Option<serde_json::Value> {
        let Some(symbol) = self.symbol.as_ref().or(self.preceding_symbol.as_ref()) else {
            return Some(module_symbol_match(
                &self.runtime_address,
                self.module.as_ref()?,
                self.module_offset.as_deref(),
            ));
        };
        let parse = |address: &str| u64::from_str_radix(address.trim_start_matches("0x"), 16).ok();
        let offset =
            parse(self.elf_address.as_deref()?)?.checked_sub(parse(&symbol.elf_address)?)?;
        let address =
            u64::from_str_radix(self.runtime_address.trim_start_matches("0x"), 16).ok()?;
        Some(serde_json::json!({
            "name": symbol.name, "address": hex(address.checked_sub(offset)?),
            "demangledName": symbol.names.demangled_name,
            "offset": hex(offset), "module": self.module, "kind": symbol.kind,
            "section": self.section, "size": symbol.size,
            "match": if self.symbol.is_none() { "nearest" } else if offset == 0 { "exact" } else { "within" },
        }))
    }

    pub(crate) fn stop_site(&self) -> serde_json::Value {
        serde_json::json!({
            "address": self.runtime_address,
            "symbol": self.symbol_location(),
            "function": self.symbol.as_ref().map(|symbol| {
                symbol.names.demangled_name.as_ref().unwrap_or(&symbol.names.display_name)
            }),
            "source_line": self.source_line,
        })
    }
}

pub fn resolve(pid: i32, address: u64, overrides: &[OverrideRule]) -> Result<ResolvedAddress> {
    resolve_address(pid, address, overrides, false)
}

fn address_section<'data, 'file, R: object::ReadRef<'data>>(
    image: &'file object::File<'data, R>,
    address: u64,
) -> Option<object::Section<'data, 'file, R>> {
    image.sections().find(|section| {
        section.kind() != object::SectionKind::Metadata
            && section.address() != 0
            && address
                .checked_sub(section.address())
                .is_some_and(|delta| delta < section.size())
    })
}

fn address_symbol<'data: 'file, 'file, R: object::ReadRef<'data> + 'file>(
    image: &'file object::File<'data, R>,
    debug: Option<&'file object::File<'data, R>>,
    link: u64,
    text_only: bool,
    section_start: Option<u64>,
) -> Option<(
    object::Symbol<'data, 'file, R>,
    &'data str,
    &'static str,
    bool,
    bool,
    u64,
)> {
    symbol_entries(image, debug)
        .filter_map(|(symbol, table, external)| {
            let name = symbol.name().ok()?;
            let kind = symbol.kind();
            if name.is_empty()
                || !has_elf_address(&symbol)
                || (text_only && kind != SymbolKind::Text)
            {
                return None;
            }
            let offset = link.checked_sub(symbol.address())?;
            let nearest = offset >= symbol.size().max(1);
            if nearest
                && !(matches!(kind, SymbolKind::Text | SymbolKind::Data | SymbolKind::Tls)
                    && section_start.is_some_and(|start| symbol.address() >= start))
            {
                return None;
            }
            Some((symbol, name, table, external, nearest, offset))
        })
        .min_by_key(|&(_, _, _, _, nearest, offset)| (nearest, offset))
}

pub(crate) fn image_symbol_match<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&object::File<'data, R>>,
    index: Option<&index::Index>,
    link: u64,
    address: u64,
    module: Option<&serde_json::Value>,
    text_only: bool,
) -> Option<serde_json::Value> {
    let section = address_section(image, link);
    let text_only = text_only
        || section
            .as_ref()
            .is_some_and(|section| section.kind() == object::SectionKind::Text);
    let section_start = section.as_ref().map(ObjectSection::address);
    let (name, kind, size, nearest, offset) = match index {
        Some(index) => index.address_details(link, text_only, section_start)?,
        None => {
            let (symbol, name, _, _, nearest, offset) =
                address_symbol(image, debug, link, text_only, section_start)?;
            (name, symbol.kind(), symbol.size(), nearest, offset)
        }
    };
    Some(serde_json::json!({
        "name":name,"address":hex(address.checked_sub(offset)?),"offset":hex(offset),
        "demangledName":crate::cpp_names::names(name).demangled_name,
        "module":module,"kind":format!("{kind:?}").to_lowercase(),"size":size,
        "section":section.and_then(|section| section.name().ok()),
        "match":if nearest { "nearest" } else if offset == 0 { "exact" } else { "within" }
    }))
}

pub(crate) fn module_symbol_match(
    address: &str,
    module: &impl serde::Serialize,
    offset: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({"address":address,"module":module,"offset":offset,"match":"module"})
}

pub(crate) fn symbol_at(pid: i32, address: u64) -> Result<Option<serde_json::Value>> {
    Ok(resolve_address(pid, address, &[], true)?.symbol_at())
}

fn resolve_address(
    pid: i32,
    address: u64,
    overrides: &[OverrideRule],
    lookup_only: bool,
) -> Result<ResolvedAddress> {
    let process = Process::open(pid)?;
    let mut result = ResolvedAddress {
        runtime_address: hex(address),
        module: None,
        instance: None,
        elf_address: None,
        module_offset: None,
        file_offset: None,
        display: None,
        symbol: None,
        symbol_override: None,
        original_symbol: None,
        preceding_symbol: None,
        section: None,
        source_line: None,
        issues: Vec::new(),
    };
    let file_mapping = process
        .modules
        .iter()
        .find_map(|module| module.mapping_at(address).map(|map| (module, map)));
    let anonymous_mapping = || {
        let map = process.anonymous.iter().find(|map| map.contains(address))?;
        let module = process
            .modules
            .iter()
            .find(|module| module.maps.iter().any(|file_map| file_map.end == map.start))?;
        Some((module, map))
    };
    let Some((module, map)) = file_mapping.or_else(anonymous_mapping) else {
        return Ok(result);
    };
    let name = module
        .path()
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default()
        .into_owned();
    if file_mapping.is_some() {
        result.module = Some(module.identity(None));
        if let Some(offset) = map.file_offset(address) {
            result.display = Some(format!("{name}+{} (file offset)", hex(offset)));
            result.file_offset = Some(hex(offset));
        }
    }
    let files = match image::Image::open(&process.root, module, process.exe.as_ref()) {
        Ok(files) => files,
        Err(e) => {
            result.issues.push(e.to_string());
            return Ok(result);
        }
    };
    let image = match files.parse() {
        Ok(image) if modules::is_executable_module(&image) => image,
        Ok(_) => return Ok(result),
        Err(e) => {
            result.issues.push(e.to_string());
            return Ok(result);
        }
    };
    let layout = Layout::new(&image, module)?;
    let relocated = if file_mapping.is_some() {
        layout.for_address(map, address)
    } else {
        layout.zerofill_address(map, address, module)
    };
    let Some((instance, link)) = relocated else {
        if file_mapping.is_some() {
            result
                .issues
                .push("address does not match a loaded ELF segment".into());
        }
        return Ok(result);
    };
    result.module = Some(module.identity(image.build_id().ok().flatten()));
    result.instance = Some(hex(instance.base));
    result.elf_address = Some(hex(link));
    result.module_offset = Some(hex(link - layout.elf_base));
    result.display = Some(format!("{name}+{}", hex(link - layout.elf_base)));
    let debug = files.debug(&process.root, module, &image);
    let debug_image = debug.as_deref().and_then(DebugFile::parse);
    result.issues.extend(
        missing_debug_sections(&image, debug_image.as_ref())
            .into_iter()
            .map(stripped_issue),
    );
    let section = lookup_only.then(|| address_section(&image, link)).flatten();
    let is_exec = map.executable();
    result.section = section
        .as_ref()
        .and_then(|section| section.name().ok())
        .map(str::to_owned);
    let section_start = section.as_ref().map(ObjectSection::address);
    let indexed = lookup_only
        .then(|| {
            index::get(
                &files.symbols,
                debug.as_ref().map(|file| &file.symbols),
                &image,
                debug_image.as_ref(),
            )
        })
        .flatten();
    let hit = match indexed {
        Some(index) => {
            let path = debug.as_ref().map(|file| file.path.to_string_lossy());
            index.address(link, is_exec, section_start, path.as_deref())
        }
        None => address_symbol(&image, debug_image.as_ref(), link, is_exec, section_start).map(
            |(sym, name, table, external, nearest, offset)| {
                let row = symbol_record(
                    name,
                    sym.address(),
                    sym.size(),
                    sym.kind(),
                    sym.flags(),
                    Source {
                        table,
                        debug_file: external
                            .then(|| debug.as_ref().expect("parsed debug image").display_path()),
                    },
                );
                (row, nearest, offset)
            },
        ),
    };
    if let Some((row, nearest, offset)) = hit {
        if nearest {
            result.preceding_symbol = Some(row);
        } else {
            result.display = Some(if offset == 0 {
                row.name.clone()
            } else {
                format!("{}+{}", row.name, hex(offset))
            });
            result.symbol = Some(row);
        }
    }
    if lookup_only {
        return Ok(result);
    }
    if let (Some(file), Some(obj)) = (debug.as_ref(), debug_image.as_ref()) {
        match dwarf_line(obj, link) {
            Ok(line) => {
                result.source_line = line.map(|mut line| {
                    line.source = Some(file.display_path());
                    line
                })
            }
            Err(e) => result.issues.push(e.to_string()),
        }
    }
    if result.source_line.is_none() {
        match dwarf_line(&image, link) {
            Ok(line) => result.source_line = line,
            Err(e) => result.issues.push(e.to_string()),
        }
    }
    if !overrides.is_empty() {
        let offset = link - layout.elf_base;
        let identity = result.module.as_ref().expect("resolved module identity");
        let start_ticks = crate::procfs::start_ticks(&process.root).ok();
        if let Some(rule) = overrides.iter().find(|rule| {
            rule.covers(offset) && rule.matches(pid, start_ticks, identity, instance.base)
        }) {
            let delta = offset - rule.offset();
            result.original_symbol = result.symbol.take();
            result.symbol = Some(rule.symbol(link - delta, is_exec));
            result.symbol_override = Some(rule.clone());
            result.display = Some(if delta == 0 {
                rule.name().into()
            } else {
                format!("{}+{}", rule.name(), hex(delta))
            });
        }
    }
    Ok(result)
}

pub(crate) struct RuntimeImports {
    pub slots: BTreeMap<u64, String>,
    plt: Vec<std::ops::Range<u64>>,
}

impl RuntimeImports {
    pub fn is_plt(&self, address: u64) -> bool {
        self.plt.iter().any(|range| range.contains(&address))
    }
}

pub(crate) fn runtime_imports(pid: i32, pc: u64) -> Option<RuntimeImports> {
    use object::{ObjectSymbolTable, RelocationFlags, RelocationTarget};
    let process = Process::open(pid).ok()?;
    let (module, map) = process
        .modules
        .iter()
        .find_map(|module| Some((module, module.executable_at(pc)?)))?;
    let bytes = module
        .read_image(&process.root, process.exe.as_ref(), IMAGE_LIMIT)
        .ok()?;
    let image = object::File::parse(&*bytes).ok()?;
    let layout = Layout::new(&image, module).ok()?;
    let (instance, _) = layout.for_address(map, pc)?;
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
        requested = dynamic_segment_imports(&bytes, architecture).unwrap_or_default();
    }
    let slots = requested
        .into_iter()
        .filter_map(|(address, name)| {
            Some((
                layout.runtime(instance, address, module, &process.anonymous)?,
                name,
            ))
        })
        .collect();
    let plt = [".plt", ".plt.sec", ".plt.got", ".iplt"]
        .into_iter()
        .filter_map(|name| {
            let section = image.section_by_name(name)?;
            let start = layout.runtime(instance, section.address(), module, &process.anonymous)?;
            Some(start..start.checked_add(section.size())?)
        })
        .collect();
    Some(RuntimeImports { slots, plt })
}

fn import_relocation(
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
fn dynamic_segment_imports(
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
                .chunks_exact(size_of::<Rela64<object::Endianness>>())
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
                .chunks_exact(size_of::<Rel64<object::Endianness>>())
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

pub(crate) fn code_start(root: &Path, address: u64) -> Option<u64> {
    let exe = fs::metadata(root.join("exe")).ok();
    let modules = modules::read(root).ok()?;
    let (module, map) = modules
        .iter()
        .find_map(|m| m.executable_at(address).map(|map| (m, map)))?;
    let bytes = module.read_image(root, exe.as_ref(), IMAGE_LIMIT).ok()?;
    let image = object::File::parse(&*bytes).ok()?;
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
        let debug = DebugFile::discover(root, module, &image)?;
        find(&debug.parse()?)
    })?;
    let runtime = instance.relocate(entry)?;
    map.contains(runtime).then_some(runtime)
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
