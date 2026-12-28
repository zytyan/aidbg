use super::*;
use std::fs::File;
use std::sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

const CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_INDEX_DIES: usize = 2_000_000;
const INDEX_BYTES: usize = 8 * 1024 * 1024;
const TYPE_INDEX_BYTES: usize = 4 * 1024 * 1024;
pub(super) const GRAPH_BYTES: usize = 4 * 1024 * 1024;

enum Work {
    Core(Weak<crate::script::core::Target>),
    Index(Weak<Data>),
    Warm(File),
}

fn queue(work: Work) -> bool {
    // Loading the other mapped files must not delay indexing the main image.
    static IMAGES: OnceLock<Option<mpsc::SyncSender<Work>>> = OnceLock::new();
    static INDEX: OnceLock<Option<mpsc::SyncSender<Work>>> = OnceLock::new();
    let (worker, name) = match &work {
        Work::Index(_) => (&INDEX, "aidbg-dwarf"),
        _ => (&IMAGES, "aidbg-images"),
    };
    if let Some(sender) = worker.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel(16);
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while let Ok(work) = receiver.recv() {
                    match work {
                        Work::Core(core) => {
                            if let Some(core) = core.upgrade() {
                                let _ = core.main_dwarf();
                            }
                        }
                        Work::Index(data) => {
                            if let Some(data) = data.upgrade() {
                                let _ = data.index.set(Index::build(&data.borrow()).ok());
                            }
                        }
                        Work::Warm(process) => {
                            use std::os::fd::AsRawFd;
                            let root =
                                PathBuf::from(format!("/proc/self/fd/{}", process.as_raw_fd()));
                            let Ok(exe) = fs::metadata(root.join("exe")) else {
                                continue;
                            };
                            let Ok(modules) = modules::read(&root) else {
                                continue;
                            };
                            if let Some(module) = modules.iter().find(|module| module.matches(&exe))
                            {
                                let _ = live_image(&root, module, Some(&exe));
                            }
                            // Only warm the verified ELF bytes. Companion DWARF
                            // and mappings are still checked on demand.
                            let mut remaining = 12 * 1024 * 1024;
                            for module in modules.iter().filter(|m| !m.matches(&exe)
                                && m.maps.iter().any(|map| map.executable())).take(8)
                            {
                                if let Ok(file) = super::super::image::Image::open_limited(
                                    &root, module, Some(&exe), remaining)
                                {
                                    remaining -= file.bytes.len() as u64;
                                }
                            }
                        }
                    }
                }
            })
            .ok()
            .map(|_| sender)
    }) {
        sender.try_send(work).is_ok()
    } else {
        false
    }
}

pub(crate) fn warm_core(core: &Arc<crate::script::core::Target>) {
    queue(Work::Core(Arc::downgrade(core)));
}

pub(crate) fn warm(pid: i32) {
    if let Ok(process) = File::open(format!("/proc/{pid}")) {
        queue(Work::Warm(process));
    }
}

type UnitId = gimli::DebugInfoOffset<usize>;
type Function = (UnitId, Offset);
pub(super) type TypeLocation = (UnitId, Offset, gimli::DwTag);

// A partial name index cannot establish uniqueness. Drop only this part if
// indexing types runs out of space, keeping the functions/globals index usable.
#[derive(Default)]
struct TypeIndex {
    names: std::collections::HashMap<String, Vec<TypeLocation>>,
    bytes: usize,
}

impl TypeIndex {
    fn add(&mut self, key: String, location: TypeLocation) -> bool {
        self.extend(key, std::iter::once(location))
    }
    fn extend(&mut self, key: String, locations: impl IntoIterator<Item = TypeLocation>) -> bool {
        let items = self.names.entry(key).or_insert_with_key(|key| {
            self.bytes += key.capacity() + 128;
            Vec::new()
        });
        let capacity = items.capacity();
        items.extend(locations);
        self.bytes += (items.capacity() - capacity) * std::mem::size_of::<TypeLocation>();
        self.bytes <= TYPE_INDEX_BYTES
    }
}

#[derive(Default)]
struct Index {
    functions: Vec<(gimli::Range, Function)>,
    max_ends: Vec<u64>,
    globals: BTreeMap<String, Vec<(UnitId, Offset)>>,
    types: Option<TypeIndex>,
}

fn unit_language(root: Option<&Die<'_>>) -> Option<gimli::DwLang> {
    match root.and_then(|e| e.attr_value(gimli::DW_AT_language)) {
        Some(AttributeValue::Language(lang)) => Some(lang),
        _ => None,
    }
}

fn is_c(lang: gimli::DwLang) -> bool {
    matches!(lang,
        gimli::DW_LANG_C | gimli::DW_LANG_C89 | gimli::DW_LANG_C99
            | gimli::DW_LANG_C11 | gimli::DW_LANG_C17)
}

pub(super) fn c_unit(unit: &Unit<Reader<'_>>) -> Result<bool> {
    Ok(unit_language(unit.entries().next_dfs()?).is_some_and(is_c))
}

pub(super) fn cpp_unit(unit: &Unit<Reader<'_>>) -> Result<bool> {
    Ok(unit_language(unit.entries().next_dfs()?).is_some_and(|lang| matches!(lang,
        gimli::DW_LANG_C_plus_plus | gimli::DW_LANG_C_plus_plus_03 | gimli::DW_LANG_C_plus_plus_11
        | gimli::DW_LANG_C_plus_plus_14 | gimli::DW_LANG_C_plus_plus_17 | gimli::DW_LANG_C_plus_plus_20)))
}

pub(super) fn unscoped_unit(root: Option<&Die<'_>>) -> bool {
    unit_language(root).is_some_and(|lang| is_c(lang) || matches!(lang,
        gimli::DW_LANG_Mips_Assembler | gimli::DW_LANG_SUN_Assembler | gimli::DW_LANG_ALTIUM_Assembler))
}

// A cold search for an application name can exhaust the foreground DIE
// budget in an unrelated debug companion before its index is published.
// Plain DW_AT_name strings are contiguous, even when referenced by index.
// Only absence is conclusive. Names assembled from scopes or decoded with
// replacement characters still need the normal lookup.
pub(super) fn may_contain_name(dwarf: &Dwarf<Reader<'_>>, name: &str) -> bool {
    use gimli::Section;
    if dwarf.debug_info.reader().len() < MAX_DIES || name.is_empty()
        || name.contains("::") || name.contains(char::REPLACEMENT_CHARACTER)
    {
        return true;
    }
    let terminated = format!("{name}\0");
    let find = memchr::memmem::Finder::new(terminated.as_bytes());
    let strings = dwarf.debug_str.reader().slice();
    let info = dwarf.debug_info.reader().slice();
    for (i, offset) in find.find_iter(strings).enumerate() {
        // A linker may share the suffix of a longer string. A reference to
        // that suffix must contain its offset in .debug_info (strp) or
        // .debug_str_offsets (strx). Bound the extra searches for common
        // suffixes and let the ordinary lookup resolve any uncertainty.
        if offset == 0 || strings[offset - 1] == 0 || i >= 2 {
            return true;
        }
        let Ok(offset) = u32::try_from(offset) else { return true };
        // DWARF64 offsets also contain these four bytes on our LE targets.
        let bytes = offset.to_le_bytes();
        if memchr::memmem::find(info, &bytes).is_some()
            || memchr::memmem::find(dwarf.debug_str_offsets.reader().slice(), &bytes).is_some()
        {
            return true;
        }
    }
    let contains = |section: &Reader<'_>| find.find(section.slice()).is_some();
    contains(dwarf.debug_info.reader()) || contains(dwarf.debug_line_str.reader())
        || dwarf.sup().is_some_and(|sup| contains(sup.debug_str.reader()))
}

struct Part {
    index: Index,
    entries: usize,
    scopes: usize,
    bytes: usize,
}

impl Part {
    fn append(&mut self, other: Self) -> Result<()> {
        self.entries += other.entries;
        self.scopes += other.scopes;
        self.bytes += other.bytes;
        if self.entries > MAX_INDEX_DIES || self.scopes > MAX_INDEX_DIES || self.bytes > INDEX_BYTES {
            return Err(error("DWARF index budget exceeded"));
        }
        self.index.functions.extend(other.index.functions);
        for (key, locations) in other.index.globals {
            self.index.globals.entry(key).or_default().extend(locations);
        }
        if let Some(types) = &mut self.index.types {
            let complete = other.index.types.is_some_and(|part|
                part.names.into_iter().all(|(key, locations)| types.extend(key, locations)));
            if !complete { self.index.types = None; }
        }
        Ok(())
    }
}

impl Index {
    fn add_global(&mut self, name: &str, location: Function, bytes: &mut usize) -> bool {
        let entries = self.globals.entry(name.to_owned()).or_insert_with(|| {
            *bytes += name.len() + 128;
            Vec::new()
        });
        *bytes += 2 * std::mem::size_of::<Function>();
        entries.push(location);
        *bytes <= INDEX_BYTES
    }

    fn build(dwarf: &Dwarf<Reader<'_>>) -> Result<Self> {
        use gimli::Section;
        // Split only large images, at CU boundaries. There is one background
        // index queue. Its worker scans one part and starts at most three helpers.
        let size = dwarf.debug_info.reader().len();
        let jobs = if size >= 512 * 1024 {
            std::thread::available_parallelism().map_or(1, |n| n.get().min(4))
        } else { 1 };
        let mut splits = vec![(dwarf.units(), 0usize)];
        if jobs > 1 {
            let mut units = dwarf.units();
            let mut bytes = 0;
            while let Some(header) = units.next()? {
                splits.last_mut().unwrap().1 += 1;
                bytes += header.length_including_self();
                if splits.len() < jobs && bytes >= size * splits.len() / jobs && bytes < size {
                    splits.push((units.clone(), 0));
                }
            }
        } else {
            splits[0].1 = usize::MAX;
        }
        let mut index = std::thread::scope(|scope| -> Result<Index> {
            let mut chunks = splits.into_iter();
            let first = chunks.next().unwrap();
            let mut handles = Vec::new();
            for chunk in chunks {
                handles.push(std::thread::Builder::new().name("aidbg-dwarf-cu".into())
                    .spawn_scoped(scope, move || Self::scan(dwarf, chunk))?);
            }
            let mut part = Self::scan(dwarf, first)?;
            // Joining in input order preserves the candidate order across CUs.
            for handle in handles {
                part.append(handle.join().map_err(|_| error("DWARF index worker failed"))??)?;
            }
            Ok(part.index)
        })?;
        index
            .functions
            .sort_unstable_by_key(|(range, _)| range.begin);
        let mut max_end = 0;
        index.max_ends = index
            .functions
            .iter()
            .map(|(range, _)| {
                max_end = max_end.max(range.end);
                max_end
            })
            .collect();
        Ok(index)
    }

    fn scan<'a>(dwarf: &Dwarf<Reader<'a>>,
        (mut units, count): (gimli::DebugInfoUnitHeadersIter<Reader<'a>>, usize)) -> Result<Part> {
        let mut index = Self { types: Some(TypeIndex::default()), ..Self::default() };
        let mut ranges_budget = ScanBudget {
            scanned: 0,
            limit: MAX_INDEX_DIES,
            deadline: None,
        };
        let mut global_budget = ScanBudget {
            scanned: 0,
            limit: MAX_INDEX_DIES,
            deadline: None,
        };
        let mut bytes = 0;
        for _ in 0..count {
            let Some(header) = units.next()? else { break };
            let Some(id) = gimli::UnitOffset(0).to_debug_info_offset(&header) else {
                continue;
            };
            let unit = dwarf.unit(header)?;
            // Plain C file-scope variables can be collected during the type
            // pass. Leave namespaces, specifications and other languages to
            // the scope walker, which also handles out-of-line definitions.
            let mut simple = c_unit(&unit)?;
            let mut globals = Vec::new();
            let mut entries = unit.entries_raw(None)?;
            let mut storage = Die::null();
            while !entries.is_empty() {
                // Members, parameters and most other DIEs cannot contribute
                // to these indexes. Skip their payload, never their children.
                let mut probe = entries.clone();
                let Some(abbrev) = probe.read_abbreviation()? else {
                    entries = probe;
                    continue;
                };
                ranges_budget.entry()?;
                let tag = abbrev.tag();
                if tag != gimli::DW_TAG_subprogram
                    && !(simple && matches!(tag, gimli::DW_TAG_variable | gimli::DW_TAG_namespace))
                    && !(index.types.is_some() && type_graph::definition_tag(tag))
                {
                    probe.skip_attributes(abbrev.attributes())?;
                    entries = probe;
                    continue;
                }
                entries.read_entry(&mut storage)?;
                let entry = &storage;
                if simple {
                    if entry.tag() == gimli::DW_TAG_namespace
                        || (entry.tag() == gimli::DW_TAG_variable
                            && entry.attr_value(gimli::DW_AT_specification).is_some())
                    {
                        simple = false;
                    } else if entry.depth() == 1 && entry.tag() == gimli::DW_TAG_variable
                        && !matches!(entry.attr_value(gimli::DW_AT_declaration), Some(AttributeValue::Flag(true)))
                        && let Some(key) = name(dwarf, &unit, entry)?
                    {
                        globals.push((key, entry.offset()));
                    }
                }
                if let Some(types) = &mut index.types
                    && type_graph::is_definition(entry)
                {
                    let complete = match name(dwarf, &unit, entry) {
                        Ok(Some(key)) => types.add(key, (id, entry.offset(), entry.tag())),
                        Ok(None) => true,
                        Err(_) => false,
                    };
                    if !complete {
                        index.types = None;
                    }
                }
                if entry.tag() == gimli::DW_TAG_subprogram {
                    let mut ranges = dwarf.die_ranges(&unit, entry)?;
                    while let Some(range) = ranges.next()? {
                        bytes += std::mem::size_of::<(gimli::Range, Function)>()
                            + std::mem::size_of::<u64>();
                        if bytes > INDEX_BYTES {
                            return Err(error("DWARF index range budget exceeded"));
                        }
                        index.functions.push((range, (id, entry.offset())));
                    }
                }
            }
            if simple {
                for (key, offset) in globals {
                    if !index.add_global(&key, (id, offset), &mut bytes) {
                        return Err(error("DWARF index name budget exceeded"));
                    }
                }
                continue;
            }
            find_variable(
                dwarf,
                &unit,
                "",
                None,
                &mut global_budget,
                None,
                Some(&mut |name, _, _, candidate| {
                    index.add_global(name, (id, candidate.offset), &mut bytes)
                }),
                false,
                None,
            )?;
            if bytes > INDEX_BYTES {
                return Err(error("DWARF index name budget exceeded"));
            }
        }
        Ok(Part { index, entries: ranges_budget.scanned, scopes: global_budget.scanned, bytes })
    }
}

pub(super) struct Data {
    id: OnceLock<String>,
    pub(super) build_id: Option<String>,
    sections: DwarfSections<Vec<u8>>,
    index: OnceLock<Option<Index>>,
    pub(super) unscoped_only: OnceLock<bool>,
    index_queued: AtomicBool,
    pub(super) graphs: Mutex<type_graph::GraphCache>,
    pub(super) bindings: Mutex<binding::Recipes>,
    pub(super) sources: source_cache::Sources,
    lines: Mutex<super::recent::Recent<u64, Option<Line>>>,
    inline: Mutex<super::recent::Recent<u64, Vec<InlineFrame>>>,
    pub(super) visible: Mutex<super::recent::Recent<(u64, usize), Arc<offline::VisibleVariables>>>,
    section_bytes: usize,
}

// Cache only successful lookups, including a definite absence of metadata.
fn cached_address<T: Clone>(
    cache: &Mutex<super::recent::Recent<u64, T>>,
    pc: u64,
    lookup: impl FnOnce() -> Result<T>,
    counters: [&'static str; 2],
) -> Result<T> {
    if let Some(value) = cache
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&pc)
        .cloned()
    {
        crate::snapshot_timing::count(counters[0]);
        return Ok(value);
    }
    crate::snapshot_timing::count(counters[1]);
    let value = lookup()?;
    let mut cache = cache.lock().unwrap_or_else(|poison| poison.into_inner());
    cache.put(pc, value.clone(), 1024);
    Ok(value)
}

impl Data {
    pub fn load<'data, R: object::ReadRef<'data>>(
        obj: &object::File<'data, R>,
        limit: u64,
        prepare_index: bool,
    ) -> Result<Arc<Self>> {
        let section_bytes = std::cell::Cell::new(0);
        let sections = load_sections(obj, limit, |bytes| {
            section_bytes.set(section_bytes.get() + bytes.len());
            bytes.into_owned()
        })?;
        let data = Arc::new(Self {
            id: OnceLock::new(),
            build_id: obj.build_id()?.map(crate::modules::id_hex),
            sections,
            index: OnceLock::new(),
            unscoped_only: OnceLock::new(),
            index_queued: AtomicBool::new(false),
            graphs: Mutex::default(),
            bindings: Mutex::default(),
            sources: source_cache::Sources::default(),
            lines: Mutex::default(),
            inline: Mutex::default(),
            visible: Mutex::default(),
            section_bytes: section_bytes.get(),
        });
        if prepare_index {
            data.schedule();
        }
        Ok(data)
    }

    pub(super) fn type_locations(&self, key: &str) -> Option<&[TypeLocation]> {
        let index = self.index.get()?.as_ref()?.types.as_ref()?;
        Some(index.names.get(key).map_or(&[], Vec::as_slice))
    }

    pub(super) fn may_define_global(&self, name: &str) -> bool {
        self.index
            .get()
            .and_then(Option::as_ref)
            .is_none_or(|index| {
                index
                    .globals
                    .contains_key(name.strip_prefix("::").unwrap_or(name))
            })
    }

    pub(super) fn id(&self) -> &str {
        use sha2::{Digest, Sha256};
        self.id.get_or_init(|| {
            let mut digest = Sha256::new();
            let _ = self.sections.borrow(|bytes| {
                digest.update((bytes.len() as u64).to_le_bytes());
                digest.update(bytes);
                EndianSlice::new(bytes, LittleEndian)
            });
            crate::modules::id_hex(&digest.finalize())
        })
    }

    pub(super) fn line(&self, pc: u64) -> Result<Option<Line>> {
        cached_address(
            &self.lines,
            pc,
            || self.sources.line(&self.borrow(), pc),
            ["line_hit", "line_miss"],
        )
    }

    pub(super) fn inline_frames(&self, pc: u64, deadline: Instant) -> Result<Vec<InlineFrame>> {
        cached_address(
            &self.inline,
            pc,
            || self.sources.inline(&self.borrow(), pc, deadline),
            ["inline_hit", "inline_miss"],
        )
    }

    pub fn schedule(self: &Arc<Self>) {
        if !self.index_queued.swap(true, Ordering::AcqRel)
            && !queue(Work::Index(Arc::downgrade(self)))
        {
            self.index_queued.store(false, Ordering::Release);
        }
    }

    pub fn borrow(&self) -> Dwarf<Reader<'_>> {
        self.sections
            .borrow(|bytes| EndianSlice::new(bytes, LittleEndian))
    }

    pub fn functions(&self, pc: u64) -> Option<Vec<Function>> {
        let index = self.index.get()?.as_ref()?;
        let end = index
            .functions
            .partition_point(|(range, _)| range.begin <= pc);
        let start = index.max_ends[..end].partition_point(|&max| max <= pc);
        let functions: BTreeSet<_> = index.functions[start..end]
            .iter()
            .filter_map(|(range, function)| (pc < range.end).then_some(*function))
            .collect();
        Some(functions.into_iter().collect())
    }

    pub fn lookup<'a, T>(
        &self,
        dwarf: &Dwarf<Reader<'a>>,
        target: &str,
        pc: Option<u64>,
        mut shadow: Option<&mut bool>,
        deadline: Instant,
        mut evaluate: impl FnMut(&Dwarf<Reader<'a>>, &Unit<Reader<'a>>, Candidate<'a>) -> Result<T>,
    ) -> Result<Option<(usize, Result<T>)>> {
        let mut budget = ScanBudget::foreground(deadline);
        let mut best = None;
        let index = self
            .index
            .get()
            .and_then(Option::as_ref)
            .filter(|_| shadow.is_none());
        let allow_index = shadow.is_none();
        // Keep the winning declaration until lookup is complete. An index
        // published during a scan can then replace even a provisional match
        // without invoking a memory-reading callback twice.
        type Match<'a> = (usize, Result<(Unit<Reader<'a>>, Candidate<'a>)>);
        let mut scan =
            |best: &mut Option<Match<'a>>, header, pc, function| -> Result<()> {
                if Instant::now() >= deadline {
                    return Err(failure(
                        "limit_reached",
                        "DWARF variable lookup exceeded its capture budget",
                    ));
                }
                let unit = dwarf.unit(header)?;
                let Some(candidate) = find_variable(
                    dwarf,
                    &unit,
                    target,
                    pc,
                    &mut budget,
                    shadow.as_deref_mut(),
                    None,
                    false,
                    function,
                )?
                else {
                    return Ok(());
                };
                match best.as_ref() {
                    Some((priority, _)) if *priority > candidate.priority => {}
                    Some((priority, _)) if *priority == candidate.priority => {
                        *best = Some((
                            *priority,
                            Err(failure(
                                "ambiguous",
                                "multiple compilation units define the variable",
                            )),
                        ));
                    }
                    _ => {
                        let priority = candidate.priority;
                        *best = Some((priority, Ok((unit, candidate))));
                    }
                }
                Ok(())
            };
        if let Some(index) = index {
            if let Some(functions) = pc.and_then(|pc| self.functions(pc)) {
                for (unit, function) in functions {
                    scan(&mut best, dwarf.unit_header(unit)?, pc, Some(function))?;
                }
            }
            if best.is_none() {
                let name = target.strip_prefix("::").unwrap_or(target);
                if let Some(globals) = index.globals.get(name) {
                    best = match globals.as_slice() {
                        [(id, offset)] => {
                            let unit = dwarf.unit(dwarf.unit_header(*id)?)?;
                            let candidate = Candidate {
                                offset: *offset,
                                priority: 0,
                                concrete: true,
                                active: true,
                                prologue: false,
                                frame_base: None,
                                frame_base_owner: None,
                            };
                            Some((0, Ok((unit, candidate))))
                        }
                        _ => Some((
                            0,
                            Err(failure(
                                "ambiguous",
                                "multiple DWARF variables match this global name",
                            )),
                        )),
                    };
                }
            }
        } else {
            if !may_contain_name(dwarf, target) { return Ok(None); }
            let _phase = crate::snapshot_timing::phase("dwarf_variable_scan");
            let mut units = dwarf.units();
            while let Some(header) = units.next()? {
                if allow_index && self.index.get().is_some_and(Option::is_some) {
                    crate::snapshot_timing::count("variable_scan_to_index");
                    drop(_phase);
                    return self.lookup(dwarf, target, pc, None, deadline, evaluate);
                }
                scan(&mut best, header, pc, None)?;
            }
        }
        Ok(best.map(|(priority, result)| (priority,
            result.and_then(|(unit, candidate)| evaluate(dwarf, &unit, candidate)))))
    }
}

pub(super) struct LiveImage {
    pub bytes: Arc<Vec<u8>>,
    pub primary: Option<Arc<Data>>,
    pub separate: Option<Arc<Data>>,
}

impl LiveImage {
    fn prepare_index(&self) {
        for data in self.separate.iter().chain(&self.primary) {
            data.schedule();
        }
    }
}

struct Entry {
    // A companion refresh can select different DWARF even if the executable
    // has not changed. Hold its identity weakly so its bytes can be evicted.
    debug: Option<Weak<DebugFile>>,
    image: Arc<LiveImage>,
    size: usize,
}

pub(super) fn live_image(
    root: &Path,
    module: &Module,
    exe: Option<&fs::Metadata>,
) -> Result<Arc<LiveImage>> {
    load_live_image(root, module, exe, true)
}

pub(super) fn load_live_image(
    root: &Path,
    module: &Module,
    exe: Option<&fs::Metadata>,
    prepare_index: bool,
) -> Result<Arc<LiveImage>> {
    let _phase = crate::snapshot_timing::phase("dwarf_image");
    static CACHE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
    let files = super::super::image::Image::open(root, module, exe)?;
    let object = files.parse()?;
    let debug = files.debug(root, module, &object);
    let matches = |entry: &Entry| {
        Arc::ptr_eq(&entry.image.bytes, &files.bytes)
            && match (&entry.debug, &debug) {
                (Some(previous), Some(current)) => previous.as_ptr() == Arc::as_ptr(current),
                (None, None) => true,
                _ => false,
            }
    };
    let cached = || {
        let mut cache = CACHE.lock().unwrap_or_else(|lock| lock.into_inner());
        if let Some(index) = cache.iter().position(matches) {
            let entry = cache.remove(index);
            let image = entry.image.clone();
            cache.push(entry);
            drop(cache);
            if prepare_index {
                image.prepare_index();
            }
            return Some(image);
        }
        None
    };
    if let Some(image) = cached() { return Ok(image); }
    // The two Arcs stay alive for this whole load. Matching ELF bytes alone
    // would not distinguish an updated external debug companion.
    use super::super::image::Loads;
    static LOADS: Loads<(usize, Option<usize>)> = Loads::new();
    let _loader = LOADS.join((Arc::as_ptr(&files.bytes) as usize,
        debug.as_ref().map(|file| Arc::as_ptr(file) as usize)));
    if let Some(image) = cached() { return Ok(image); }
    let separate = debug.as_deref().and_then(DebugFile::parse);
    let load = |object: &object::File<'_>| {
        if object.section_by_name(".debug_info").is_some() {
            crate::snapshot_timing::measure("dwarf_sections", || {
                Data::load(object, 32 * 1024 * 1024, false)
            })
            .map(Some)
        } else {
            Ok(None)
        }
    };
    let separate = separate.as_ref().map(load).transpose()?.flatten();
    let primary = load(&object)?;
    let size = files.bytes.len()
        + separate
            .iter()
            .chain(&primary)
            .map(|data| data.section_bytes + INDEX_BYTES + TYPE_INDEX_BYTES + GRAPH_BYTES)
            .sum::<usize>();
    let image = Arc::new(LiveImage {
        bytes: files.bytes.clone(),
        primary,
        separate,
    });
    let mut cache = CACHE.lock().unwrap_or_else(|lock| lock.into_inner());
    if let Some(entry) = cache.iter().find(|entry| matches(entry)) {
        let image = entry.image.clone();
        drop(cache);
        if prepare_index {
            image.prepare_index();
        }
        return Ok(image);
    }
    if size <= CACHE_BYTES {
        let mut used: usize = cache.iter().map(|entry| entry.size).sum();
        while used + size > CACHE_BYTES || cache.len() >= 32 {
            used -= cache.remove(0).size;
        }
        cache.push(Entry {
            debug: debug.as_ref().map(Arc::downgrade),
            image: image.clone(),
            size,
        });
    }
    drop(cache);
    // A speculative load and the first command may race. Index only the
    // winning image, once, after releasing the cache lock.
    if prepare_index { image.prepare_index(); }
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variable_fixture(padding: usize) -> Result<offline::DwarfImage> {
        type_fixture(padding, &[4])
    }

    fn type_fixture(padding: usize, sizes: &[u8]) -> Result<offline::DwarfImage> {
        // One DWARF4 compilation unit per size. Names and unit-relative offsets
        // are deliberately the same even for conflicting definitions.
        const ABBREV: &[u8] = &[
            1, 0x11, 1, 0, 0, // compile unit with children
            2, 0x0d, 0, 0, 0, // padding member, irrelevant to the index
            3, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0, 0, // variable: name and type
            4, 0x24, 0, 0x3e, 0x0b, 0x0b, 0x0b, 0x03, 0x08, 0, 0, // encoding, size, name
            0,
        ];
        let mut info = Vec::new();
        for &size in sizes {
            let mut unit = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
            unit.resize(unit.len() + padding, 2);
            unit.extend_from_slice(b"\x03global_context\0");
            let type_offset = (unit.len() + 4) as u32;
            unit.extend(type_offset.to_le_bytes());
            unit.extend([4, 7, size]);
            unit.extend_from_slice(b"fixture_word\0\0");
            let unit_size = (unit.len() - 4) as u32;
            unit[..4].copy_from_slice(&unit_size.to_le_bytes());
            info.extend(unit);
        }
        test_image(ABBREV, info)
    }

    fn test_image(abbrev: &[u8], info: Vec<u8>) -> Result<offline::DwarfImage> {
        let sections = DwarfSections::load(|section| -> Result<_> {
            Ok(match section {
                gimli::SectionId::DebugInfo => info.clone(),
                gimli::SectionId::DebugAbbrev => abbrev.to_vec(),
                _ => vec![],
            })
        })?;
        Ok(offline::DwarfImage {
            bias: 0,
            path: PathBuf::from("variable-fixture"),
            data: Arc::new(Data {
                id: OnceLock::new(),
                build_id: None,
                sections,
                index: OnceLock::new(),
                unscoped_only: OnceLock::new(),
                index_queued: AtomicBool::new(true),
                graphs: Mutex::default(),
                bindings: Mutex::default(),
                sources: source_cache::Sources::default(),
                lines: Mutex::default(),
                inline: Mutex::default(),
                visible: Mutex::default(),
                section_bytes: info.len() + abbrev.len(),
            }),
        })
    }

    // Two C units can agree on the pointer and the size of its target,
    // yet disagree on an offset inside the target. Keep both candidates.
    fn pointer_fixture(offsets: &[u8]) -> Result<offline::DwarfImage> {
        const ABBREV: &[u8] = &[
            1, 0x11, 1, 0x13, 0x05, 0, 0, // compile unit, language
            2, 0x16, 0, 3, 8, 0x49, 0x13, 0, 0, // typedef
            3, 0x0f, 0, 0x49, 0x13, 0, 0, // pointer
            4, 0x13, 1, 3, 8, 0x0b, 0x0b, 0, 0, // struct
            5, 0x0d, 0, 3, 8, 0x49, 0x13, 0x38, 0x0b, 0, 0, // member
            6, 0x24, 0, 0x3e, 0x0b, 0x0b, 0x0b, 3, 8, 0, 0, // base type
            0,
        ];
        let mut info = vec![];
        for &offset in offsets {
            let mut u = vec![0,0,0,0,4,0,0,0,0,0,8,1,0x1d,0];
            u.extend_from_slice(b"\x06\x07\x04word\0");
            u.extend_from_slice(b"\x02head\0");
            let pointer = (u.len()+4) as u32;
            u.extend(pointer.to_le_bytes());
            u.push(3);
            u.extend((pointer+5).to_le_bytes());
            u.extend_from_slice(b"\x04item\0\x10\x05value\0");
            u.extend(14_u32.to_le_bytes());
            u.push(offset);
            u.extend_from_slice(b"\x05next\0");
            u.extend(pointer.to_le_bytes());
            u.extend([8,0,0]);
            let size = (u.len()-4) as u32;
            u[..4].copy_from_slice(&size.to_le_bytes());
            info.extend(u);
        }
        test_image(ABBREV, info)
    }

    #[test]
    fn deferred_c_pointers_keep_all_origins_and_full_exports_separate() -> Result<()> {
        use type_graph::{Node, TypeNameMatch};
        let deadline = Instant::now() + Duration::from_secs(3);
        for conflict in [false, true] {
            let image = pointer_fixture(&[0, if conflict {4} else {0}])?;
            let weak = Arc::downgrade(&image.data);
            index_types(&image)?;
            let (mut rows, count) = image.type_graphs("head", TypeNameMatch::Expression, true, 0, 5, deadline)?;
            assert_eq!((rows.len(), count), (1, 2));
            let mut ptr = rows.pop().unwrap().1;
            let Node::Pointer { element } = ptr.nodes[ptr.root] else { panic!() };
            ptr.root = element;
            assert_eq!(ptr.size(), Some(16));
            assert!(matches!(&ptr.nodes[element], Node::Aggregate { fields, .. } if fields.is_empty()));
            let (full, _) = exact(&image, "head", 0, 5)?;
            assert_eq!(full.len(), if conflict {2} else {1});
            let graph = &full[0].1;
            let Node::Pointer { element } = graph.nodes[graph.root] else { panic!() };
            assert!(matches!(&graph.nodes[element], Node::Aggregate { fields, .. } if fields.len()==2));
            drop(full);
            drop(image);
            if conflict {
                assert!(ptr.expand(deadline).err().unwrap().to_string().contains("conflicting"));
            } else {
                assert!(ptr.clone().expand(Instant::now()).is_err());
                let layout = ptr.clone().expand(deadline)?;
                let cached = ptr.expand(deadline)?;
                assert!(Arc::ptr_eq(&layout.info, &cached.info));
                let Node::Aggregate { fields, .. } = &layout.nodes[layout.root] else { panic!() };
                assert_eq!(fields.len(), 2);
                assert!(matches!(layout.nodes[fields[1].ty], Node::Pointer { element } if element == layout.root));
            }
            assert!(weak.upgrade().is_none(), "DWARF cache retained its owning image");
        }
        Ok(())
    }

    fn exact(image: &offline::DwarfImage, name: &str, offset: usize, limit: usize)
        -> Result<(Vec<(String, type_graph::Graph)>, usize)>
    {
        image.type_graphs(name, type_graph::TypeNameMatch::Exact, true,
                          offset, limit, Instant::now() + Duration::from_secs(3))
    }

    fn index_types(image: &offline::DwarfImage) -> Result<()> {
        let index = Index::build(&image.data.borrow())?;
        assert!(image.data.index.set(Some(index)).is_ok());
        Ok(())
    }

    #[test]
    fn cached_variable_recipes_relocate_and_use_current_registers() -> Result<()> {
        struct NoMemory;
        impl crate::unwind::UnwindMemory for NoMemory {
            fn read_word(&self, _: u64, _: usize) -> Result<u64> {
                panic!("locating these lvalues needs no memory reads")
            }
        }
        const ABBREV: &[u8] = &[
            1, 0x11, 1, 0, 0,
            2, 0x24, 0, 0x3e, 0x0b, 0x0b, 0x0b, 3, 8, 0, 0,
            3, 0x34, 0, 3, 8, 0x49, 0x13, 2, 0x18, 0, 0, // location: exprloc
            4, 0x2e, 1, 3, 8, 0x11, 1, 0x12, 6, 0x40, 0x18, 0, 0, // function with CFA frame base
            0,
        ];
        let mut unit = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1, 2, 7, 8];
        unit.extend_from_slice(b"word\0");
        let mut direct = vec![0x03]; // DW_OP_addr
        direct.extend(0x1000u64.to_le_bytes());
        for (name, expr) in [("absolute", &direct[..]), ("relative", &[0x70, 4][..]),
                            ("reg", &[0x50][..]), ("missing", &[][..])] {
            unit.push(3);
            unit.extend(name.as_bytes());
            unit.push(0);
            unit.extend(12u32.to_le_bytes());
            unit.push(expr.len() as u8);
            unit.extend(expr);
        }
        unit.extend_from_slice(b"\x04function\0");
        unit.extend(0x4000u64.to_le_bytes());
        unit.extend(64u32.to_le_bytes());
        unit.extend([1, 0x9c]); // DW_OP_call_frame_cfa
        unit.extend_from_slice(b"\x03absolute\0"); // shadows the global
        unit.extend(12u32.to_le_bytes());
        unit.extend([2, 0x91, 0x78, 0, 0]); // DW_OP_fbreg -8, end function and CU
        let len = (unit.len() - 4) as u32;
        unit[..4].copy_from_slice(&len.to_le_bytes());
        let image = test_image(ABBREV, unit)?;
        index_types(&image)?;
        let bind = |name, bias| image.bind_variable(name, None, bias,
            Instant::now() + Duration::from_secs(2), true)?.ok_or_else(|| error("missing variable"));
        let mut regs = Registers::empty();
        let relative = bind("relative", 0)?;
        let reg = bind("reg", 0)?;
        for base in [0x2000, 0x9000] {
            regs.set(gimli::Register(0), Some(base));
            let absolute = bind("absolute", i128::from(base))?;
            assert!(matches!(absolute.place(&NoMemory, regs, || unreachable!())?,
                Place::Address(addr) if addr == base + 0x1000));
            assert!(matches!(relative.place(&NoMemory, regs, || None)?,
                Place::Address(addr) if addr == base + 4));
            assert!(matches!(reg.place(&NoMemory, regs, || None)?,
                Place::Bytes(bytes) if bytes == base.to_le_bytes()));
        }
        for (pc, expected) in [(0x4010, Some(0x4ff8)), (0x4000, None), (0x4100, Some(0x1000))] {
            let bound = image.bind_variable("absolute", Some(pc), 0,
                Instant::now() + Duration::from_secs(2), true)?.unwrap();
            match (bound.place(&NoMemory, regs, || Some(0x5000)), expected) {
                (Ok(Place::Address(addr)), Some(value)) => assert_eq!(addr, value),
                (Err(err), None) => assert!(err.to_string().contains("uninitialized")),
                _ => panic!("unexpected storage for pc {pc:x}"),
            }
            if pc == 0x4010 {
                assert!(matches!(bound.place(&NoMemory, regs, || Some(0x7000))?,
                    Place::Address(0x6ff8)));
            }
        }
        let missing = bind("missing", 0)?;
        assert_eq!(missing.graph.size(), Some(8));
        assert!(missing.place(&NoMemory, regs, || None).is_err());
        Ok(())
    }

    #[test]
    fn scoped_type_search_skips_large_c_units_but_keeps_mixed_images() -> Result<()> {
        // The libc debug companion alone can exceed the foreground scan limit.
        const ABBREV: &[u8] = &[
            1, 0x11, 1, 0x13, 5, 0, 0, // compile unit, language
            2, 0x0d, 0, 0, 0,          // padding
            3, 0x39, 1, 3, 8, 0, 0,    // namespace
            4, 0x24, 0, 0x3e, 0x0b, 0x0b, 0x0b, 3, 8, 0, 0, // base type
            0,
        ];
        let unit = |lang: gimli::DwLang, padding: usize, scoped: bool| {
            let mut u = vec![0,0,0,0,4,0,0,0,0,0,8,1];
            u.extend(lang.0.to_le_bytes());
            u.extend_from_slice(b"\x04\x07\x04word\0");
            u.resize(u.len() + padding, 2);
            if scoped { u.extend_from_slice(b"\x03app\0\x04\x07\x08Item\0\0"); }
            u.push(0);
            let length = (u.len() - 4) as u32;
            u[..4].copy_from_slice(&length.to_le_bytes());
            u
        };
        let mut info = unit(gimli::DW_LANG_C11, MAX_DIES, false);
        info.extend(unit(gimli::DW_LANG_Mips_Assembler, 0, false));
        let libc = test_image(ABBREV, info.clone())?;
        assert!(exact(&libc, "std::vector<bool>", 0, 5)?.0.is_empty());
        assert_eq!(libc.data.unscoped_only.get(), Some(&true));
        assert_eq!(exact(&libc, "word", 0, 1)?.0[0].1.size(), Some(4));
        // A single hit cannot prove uniqueness if the remaining units exceed the budget.
        assert!(exact(&libc, "word", 0, 5).is_err());
        assert_eq!(exact(&libc, "LookupFixtureType", 0, 5)?.1, 0);

        info.extend(unit(gimli::DW_LANG_C_plus_plus, 0, true));
        let mixed = test_image(ABBREV, info)?;
        assert!(exact(&mixed, "std::vector<bool>", 0, 5)?.0.is_empty());
        assert_eq!(exact(&mixed, "app::Item", 0, 5)?.0[0].1.size(), Some(8));
        // An unspecified language cannot prove that the image has no scopes.
        let unknown = test_image(ABBREV, unit(gimli::DwLang(0), 0, true))?;
        assert_eq!(exact(&unknown, "app::Item", 0, 5)?.1, 1);
        Ok(())
    }

    #[test]
    fn cold_name_filter_keeps_inline_and_referenced_strings() -> Result<()> {
        let sections = DwarfSections::load(|section| -> Result<_> {
            Ok(match section {
                gimli::SectionId::DebugInfo => {
                    let mut bytes = vec![0; MAX_DIES];
                    bytes.extend_from_slice(b"inline_word\0");
                    bytes
                }
                gimli::SectionId::DebugStr => b"shared_word\0".to_vec(),
                gimli::SectionId::DebugLineStr => b"line_word\0".to_vec(),
                _ => vec![],
            })
        })?;
        let dwarf = sections.borrow(|bytes| EndianSlice::new(bytes, LittleEndian));
        for name in ["inline_word", "shared_word", "line_word", "app::Item", "lossy\u{fffd}"] {
            assert!(may_contain_name(&dwarf, name), "{name}");
        }
        assert!(!may_contain_name(&dwarf, "LookupFixtureType"));
        Ok(())
    }

    #[test]
    fn cold_lookup_distinguishes_substrings_from_shared_suffixes() -> Result<()> {
        // The source-step fixture has a global "seen". libc debug strings
        // include all three longer names even when no DIE references "seen".
        let strings = b"seen_initialized\0colon_seen\0xdigits_seen\0";
        let suffix = b"seen_initialized\0colon_".len() as u32;
        for (direct, indexed) in [(false, false), (true, false), (false, true)] {
            let sections = DwarfSections::load(|section| -> Result<_> {
                Ok(match section {
                    gimli::SectionId::DebugInfo => {
                        let mut bytes = vec![0; MAX_DIES];
                        if direct { bytes.extend(suffix.to_le_bytes()); }
                        bytes
                    }
                    gimli::SectionId::DebugStr => strings.to_vec(),
                    gimli::SectionId::DebugStrOffsets if indexed => (suffix as u64).to_le_bytes().to_vec(),
                    _ => vec![],
                })
            })?;
            let dwarf = sections.borrow(|bytes| EndianSlice::new(bytes, LittleEndian));
            assert_eq!(may_contain_name(&dwarf, "seen"), direct || indexed);
            assert!(may_contain_name(&dwarf, "colon_seen"));
            assert!(!may_contain_name(&dwarf, "colon"));
        }
        Ok(())
    }

    #[test]
    fn named_types_skip_unrelated_dies_and_share_only_immutable_layouts() -> Result<()> {
        let image = variable_fixture(MAX_DIES)?;
        // A scan cannot reach this definition. An incomplete scan must not
        // become a persistent negative result.
        assert!(exact(&image, "fixture_word", 0, 5).is_err());
        index_types(&image)?;
        let (mut rows, count) = exact(&image, "fixture_word", 0, 5)?;
        assert_eq!(count, 1);
        let mut graph = rows.pop().unwrap().1;
        assert_eq!(graph.size(), Some(4));
        let element = graph.root;
        graph.nodes_mut().push(type_graph::Node::Pointer { element });
        let mut other_path = image.clone();
        other_path.path = PathBuf::from("same-image-different-path");
        let (cached, _) = exact(&other_path, "fixture_word", 0, 5)?;
        assert!(Arc::ptr_eq(&graph.info, &cached[0].1.info));
        assert_eq!(cached[0].1.module, other_path.path);
        assert_eq!(cached[0].1.nodes.len() + 1, graph.nodes.len());
        assert!(exact(&image, "struct fixture_word", 0, 5)?.0.is_empty());
        assert!(exact(&image, "absent", 0, 5)?.0.is_empty());

        // A replacement image has the same path, DIE offset and name.
        let replacement = type_fixture(MAX_DIES, &[8])?;
        index_types(&replacement)?;
        let other = exact(&replacement, "fixture_word", 0, 5)?.0.pop().unwrap().1;
        assert_eq!(other.size(), Some(8));
        assert!(!Arc::ptr_eq(&other.info, &graph.info));
        Ok(())
    }

    #[test]
    fn large_index_keeps_cu_order_and_ambiguous_globals() -> Result<()> {
        // Interleave skipped DIEs and definitions across multiple shard boundaries.
        // Serial and parallel builders must preserve the same CU order.
        let sizes = [4, 8, 4, 8, 8, 4, 8, 4];
        let image = type_fixture(68_000, &sizes)?;
        index_types(&image)?;
        let locations = image.data.type_locations("fixture_word").unwrap();
        assert_eq!(locations.len(), sizes.len());
        assert!(locations.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for (i, size) in sizes.into_iter().enumerate() {
            let (rows, _) = exact(&image, "fixture_word", i, 1)?;
            assert_eq!(rows[0].1.size(), Some(size as usize));
        }
        let mut evaluated = false;
        let result = image.data.lookup(&image.data.borrow(), "global_context", None, None,
            Instant::now() + Duration::from_secs(2), |_, _, _| { evaluated = true; Ok(()) })?;
        assert!(result.unwrap().1.is_err());
        assert!(!evaluated);
        Ok(())
    }

    #[test]
    fn unindexed_ambiguity_never_materializes_the_first_candidate() -> Result<()> {
        let image = type_fixture(0, &[4, 8])?;
        let result = image.data.lookup(&image.data.borrow(), "global_context", None, None,
            Instant::now() + Duration::from_secs(2),
            |_, _, _| -> Result<()> { panic!("must settle ambiguity before reading") })?;
        assert!(result.unwrap().1.is_err());
        Ok(())
    }

    #[test]
    fn glob_resume_matches_cold_page_across_units() -> Result<()> {
        let sizes = [4, 8, 4, 2];
        let image = type_fixture(16, &sizes)?;
        let page = |img: &offline::DwarfImage, offset| img.type_graphs(
            "fixture_*", type_graph::TypeNameMatch::Glob, false, offset, 2,
            Instant::now() + Duration::from_secs(2));
        assert_eq!(page(&image, 0)?.1, 2);
        let (resumed, count) = page(&image, 1)?;
        let (cold, expected) = page(&type_fixture(16, &sizes)?, 1)?;
        assert_eq!(count, expected);
        assert!(resumed == cold);
        assert_eq!(resumed[0].1.size(), Some(8));
        Ok(())
    }

    #[test]
    fn type_index_preserves_duplicates_ambiguity_and_pagination() -> Result<()> {
        for sizes in [&[4, 4][..], &[4, 8][..]] {
            let image = type_fixture(0, sizes)?;
            let (cold, count) = exact(&image, "fixture_word", 0, 5)?;
            assert_eq!(count, 2);
            assert_eq!(cold.len(), if sizes[0] == sizes[1] { 1 } else { 2 });
            *image.data.graphs.lock().unwrap() = Default::default();
            index_types(&image)?;
            let (first, count) = exact(&image, "fixture_word", 0, 1)?;
            assert_eq!(count, 1);
            assert_eq!(first[0].1.size(), Some(4));
            let (all, count) = exact(&image, "fixture_word", 0, 5)?;
            assert!(all == cold);
            assert_eq!(count, 2);
            let (last, count) = exact(&image, "fixture_word", 1, 5)?;
            assert_eq!(last[0].1.size(), Some(sizes[1] as usize));
            assert_eq!(count, 2);
            assert_eq!(exact(&image, "fixture_word", 0, 5)?.1, 2);
        }
        Ok(())
    }

    #[test]
    fn variable_type_lookup_uses_the_index_and_distinguishes_limits_from_misses() -> Result<()> {
        let fixture = variable_fixture(120_000)?;
        let start = Instant::now();
        let cold =
            fixture.variable_type_graph("global_context", None, start + Duration::from_secs(2))?;
        let cold_elapsed = start.elapsed();
        assert!(cold.is_some());
        let cached = fixture.variable_type_graph("global_context", None, start + Duration::from_secs(2))?;
        assert!(Arc::ptr_eq(&cold.as_ref().unwrap().info, &cached.as_ref().unwrap().info));

        let index = Index::build(&fixture.data.borrow())?;
        assert!(fixture.data.index.set(Some(index)).is_ok());
        let start = Instant::now();
        for _ in 0..100 {
            assert!(
                fixture.variable_type_graph(
                    "global_context",
                    None,
                    start + Duration::from_secs(2)
                )? == cold
            );
        }
        eprintln!(
            "typeOfVar on a synthetic 120k-DIE image: unindexed {cold_elapsed:?}, indexed mean {:?}",
            start.elapsed() / 100
        );
        assert!(
            fixture
                .variable_type_graph("absent", None, start + Duration::from_secs(2))?
                .is_none()
        );

        let large = variable_fixture(MAX_DIES)?;
        assert!(large.variable_type_graph("absent", None, Instant::now() + Duration::from_secs(2))?.is_none());
        let stopped =
            large.variable_type_graph("global_context", None, Instant::now() + Duration::from_secs(2));
        assert!(
            stopped
                .err()
                .is_some_and(|err| variable_query_limited(err.as_ref()))
        );
        Ok(())
    }

    #[test]
    fn source_cache_preserves_hits_and_does_not_store_failed_lookups() -> Result<()> {
        let counters = ["test_hit", "test_miss"];
        let cache = Mutex::default();
        assert!(
            cached_address(
                &cache,
                1,
                || -> Result<Option<u64>> { Err(error("deadline expired")) },
                counters
            )
            .is_err()
        );
        assert_eq!(
            cached_address(&cache, 1, || Ok(Some(7)), counters)?,
            Some(7)
        );
        assert_eq!(
            cached_address(&cache, 1, || panic!("cached source was reparsed"), counters)?,
            Some(7)
        );
        assert_eq!(cached_address(&cache, 2, || Ok(None), counters)?, None);
        assert_eq!(
            cached_address(&cache, 2, || panic!("cached miss was reparsed"), counters)?,
            None
        );
        for address in 3..=1025 {
            assert_eq!(
                cached_address(&cache, address, || Ok(Some(address)), counters)?,
                Some(address)
            );
        }
        assert_eq!(cache.lock().unwrap().len(), 1024);
        Ok(())
    }
}
