use super::*;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

const CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_INDEX_DIES: usize = 2_000_000;
const INDEX_BYTES: usize = 8 * 1024 * 1024;

enum Work {
    Index(Weak<Data>),
    Warm(File),
}

fn queue(work: Work) -> bool {
    static WORKER: OnceLock<Option<mpsc::SyncSender<Work>>> = OnceLock::new();
    if let Some(sender) = WORKER.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel(16);
        std::thread::Builder::new()
            .name("aidbg-dwarf".into())
            .spawn(move || {
                while let Ok(work) = receiver.recv() {
                    match work {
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

pub(crate) fn warm(pid: i32) {
    if let Ok(process) = File::open(format!("/proc/{pid}")) {
        queue(Work::Warm(process));
    }
}

type UnitId = gimli::DebugInfoOffset<usize>;
type Function = (UnitId, Offset);

#[derive(Default)]
struct Index {
    functions: Vec<(gimli::Range, Function)>,
    max_ends: Vec<u64>,
    globals: BTreeMap<String, Vec<(UnitId, Offset)>>,
}

impl Index {
    fn build(dwarf: &Dwarf<Reader<'_>>) -> Result<Self> {
        let mut index = Self::default();
        let mut units = dwarf.units();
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
        while let Some(header) = units.next()? {
            let Some(id) = gimli::UnitOffset(0).to_debug_info_offset(&header) else {
                continue;
            };
            let unit = dwarf.unit(header)?;
            let mut entries = unit.entries();
            while let Some(entry) = entries.next_dfs()? {
                ranges_budget.entry()?;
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
            find_variable(
                dwarf,
                &unit,
                "",
                None,
                &mut global_budget,
                None,
                Some(&mut |name, _, _, candidate| {
                    let entries = index.globals.entry(name.to_owned()).or_insert_with(|| {
                        bytes += name.len() + 128;
                        Vec::new()
                    });
                    bytes += 2 * std::mem::size_of::<(UnitId, Offset)>();
                    entries.push((id, candidate.offset));
                    bytes <= INDEX_BYTES
                }),
                false,
                None,
            )?;
            if bytes > INDEX_BYTES {
                return Err(error("DWARF index name budget exceeded"));
            }
        }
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
}

pub(super) struct Data {
    id: OnceLock<String>,
    pub(super) build_id: Option<String>,
    sections: DwarfSections<Vec<u8>>,
    index: OnceLock<Option<Index>>,
    index_queued: AtomicBool,
    pub(super) sources: source_cache::Sources,
    lines: Mutex<BTreeMap<u64, Option<Line>>>,
    inline: Mutex<BTreeMap<u64, Vec<InlineFrame>>>,
    pub(super) visible: Mutex<BTreeMap<(u64, usize), Arc<offline::VisibleVariables>>>,
    section_bytes: usize,
}

// Cache only successful lookups, including a definite absence of metadata.
fn cached_address<T: Clone>(
    cache: &Mutex<BTreeMap<u64, T>>,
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
    if cache.len() >= 1024 {
        cache.pop_first();
    }
    cache.insert(pc, value.clone());
    Ok(value)
}

impl Data {
    pub fn load<'data, R: object::ReadRef<'data>>(
        obj: &object::File<'data, R>,
        limit: u64,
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
            index_queued: AtomicBool::new(false),
            sources: source_cache::Sources::default(),
            lines: Mutex::new(BTreeMap::new()),
            inline: Mutex::new(BTreeMap::new()),
            visible: Mutex::new(BTreeMap::new()),
            section_bytes: section_bytes.get(),
        });
        data.schedule();
        Ok(data)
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
        let mut scan =
            |best: &mut Option<(usize, Result<T>)>, header, pc, function| -> Result<()> {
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
                        *best = Some((priority, evaluate(dwarf, &unit, candidate)));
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
                                ranges: Arc::from([]),
                                prologue: false,
                                frame_base: None,
                                frame_base_owner: None,
                            };
                            Some((0, evaluate(dwarf, &unit, candidate)))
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
            let mut units = dwarf.units();
            while let Some(header) = units.next()? {
                scan(&mut best, header, pc, None)?;
            }
        }
        Ok(best)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp(u64, u64, u64, i64, i64, i64, i64);

impl From<&fs::Metadata> for Stamp {
    fn from(info: &fs::Metadata) -> Self {
        Self(
            info.dev(),
            info.ino(),
            info.len(),
            info.mtime(),
            info.mtime_nsec(),
            info.ctime(),
            info.ctime_nsec(),
        )
    }
}

pub(super) struct LiveImage {
    pub bytes: Arc<Vec<u8>>,
    pub primary: Option<Arc<Data>>,
    pub separate: Option<Arc<Data>>,
    loaded: Instant,
}

struct Entry {
    stamp: Stamp,
    namespace: Option<(u64, u64)>,
    path: PathBuf,
    image: Arc<LiveImage>,
    size: usize,
}

pub(super) fn live_image(
    root: &Path,
    module: &Module,
    exe: Option<&fs::Metadata>,
) -> Result<Arc<LiveImage>> {
    let _phase = crate::snapshot_timing::phase("dwarf_image");
    static CACHE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
    let mut file = module.open(root, exe.is_some_and(|exe| module.matches(exe)))?;
    let stamp = Stamp::from(&file.metadata()?);
    let namespace = fs::metadata(root.join("ns/mnt"))
        .ok()
        .map(|stat| (stat.dev(), stat.ino()));
    let path = module.path();
    let matched =
        |entry: &Entry| entry.stamp == stamp && entry.namespace == namespace && entry.path == path;
    {
        let mut cache = CACHE.lock().unwrap_or_else(|lock| lock.into_inner());
        if let Some(index) = cache.iter().position(matched) {
            let entry = cache.remove(index);
            // Refresh negative lookups so newly installed separate debug info is picked up.
            if (entry.image.separate.is_some() || entry.image.primary.is_some())
                || entry.image.loaded.elapsed() < Duration::from_secs(30)
            {
                let image = entry.image.clone();
                for data in image.separate.iter().chain(&image.primary) {
                    data.schedule();
                }
                cache.push(entry);
                crate::snapshot_timing::count("image_hit");
                return Ok(image);
            }
        }
    }
    crate::snapshot_timing::count("image_miss");
    if stamp.2 > IMAGE_LIMIT {
        return Err(error("module exceeds image byte budget"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(IMAGE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > IMAGE_LIMIT || Stamp::from(&file.metadata()?) != stamp {
        return Err(error("module changed during image read"));
    }
    let object = object::File::parse(&*bytes)?;
    let debug = crate::snapshot_timing::measure("external_debug", || {
        DebugFile::discover(root, module, &object)
    });
    let separate = debug.as_ref().and_then(DebugFile::parse);
    let load = |object: &object::File<'_>| {
        if object.section_by_name(".debug_info").is_some() {
            crate::snapshot_timing::measure("dwarf_sections", || {
                Data::load(object, 32 * 1024 * 1024)
            })
            .map(Some)
        } else {
            Ok(None)
        }
    };
    let separate = separate.as_ref().map(load).transpose()?.flatten();
    let primary = load(&object)?;
    let size = bytes.len()
        + separate
            .iter()
            .chain(&primary)
            .map(|data| data.section_bytes + INDEX_BYTES)
            .sum::<usize>();
    let image = Arc::new(LiveImage {
        bytes: Arc::new(bytes),
        primary,
        separate,
        loaded: Instant::now(),
    });
    let mut cache = CACHE.lock().unwrap_or_else(|lock| lock.into_inner());
    if let Some(entry) = cache.iter().find(|entry| matched(entry)) {
        return Ok(entry.image.clone());
    }
    if size <= CACHE_BYTES {
        let mut used: usize = cache.iter().map(|entry| entry.size).sum();
        while used + size > CACHE_BYTES || cache.len() >= 32 {
            used -= cache.remove(0).size;
        }
        cache.push(Entry {
            stamp,
            namespace,
            path,
            image: image.clone(),
            size,
        });
    }
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variable_fixture(padding: usize) -> Result<offline::DwarfImage> {
        // DWARF4 unit containing optional type DIEs, one global and its type.
        const ABBREV: &[u8] = &[
            1, 0x11, 1, 0, 0, // compile unit with children
            2, 0x24, 0, 0, 0, // padding DIE
            3, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0, 0, // variable: name and type
            4, 0x24, 0, 0x3e, 0x0b, 0x0b, 0x0b, 0, 0, // base type: encoding and size
            0,
        ];
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 8, 1];
        info.resize(info.len() + padding, 2);
        info.extend_from_slice(b"\x03global_context\0");
        let type_offset = (info.len() + 4) as u32;
        info.extend(type_offset.to_le_bytes());
        info.extend([4, 7, 4, 0]);
        let unit_size = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&unit_size.to_le_bytes());
        let sections = DwarfSections::load(|section| -> Result<_> {
            Ok(match section {
                gimli::SectionId::DebugInfo => info.clone(),
                gimli::SectionId::DebugAbbrev => ABBREV.to_vec(),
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
                index_queued: AtomicBool::new(true),
                sources: source_cache::Sources::default(),
                lines: Mutex::default(),
                inline: Mutex::default(),
                visible: Mutex::default(),
                section_bytes: info.len() + ABBREV.len(),
            }),
        })
    }

    #[test]
    fn variable_type_lookup_uses_the_index_and_distinguishes_limits_from_misses() -> Result<()> {
        let fixture = variable_fixture(120_000)?;
        let start = Instant::now();
        let cold =
            fixture.variable_type_graph("global_context", None, start + Duration::from_secs(2))?;
        let cold_elapsed = start.elapsed();
        assert!(cold.is_some());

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
        let stopped =
            large.variable_type_graph("absent", None, Instant::now() + Duration::from_secs(2));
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
        let cache = Mutex::new(BTreeMap::new());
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
