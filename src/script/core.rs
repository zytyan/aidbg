mod images;
pub(super) mod memory;

use super::{
    CoreSymbols,
    session::dwarf::{AttachedDwarf, unique_bias},
};
use crate::{
    Diagnostic, Result,
    coredump::{Coverage, ExecutableMetadata, Missing},
    elf_file::{ElfBudget, ElfFile, ElfObject},
    error, hex,
    modules::{Backing, Mapping, Module},
    regs::{self, Registers},
    symbols::inspect::{offline::DwarfImage, type_graph::{Graph, btf::Btf}},
    unwind::{MissingMemory, OfflineFrame, OfflineImage, UnwindMemory, offline_frames},
};
use object::{Object, ObjectSection, ObjectSegment, elf};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};

const MAX_STAGED_BYTES: u64 = 32 * 1024 * 1024 * 1024;
const MAX_NOTES: u64 = 64 * 1024 * 1024;

#[derive(Serialize)]
pub struct CoreInfo {
    pub target_id: String,
    pub architecture: &'static str,
    pub threads: usize,
    pub captured_bytes: String,
    pub mapped_bytes: String,
    pub symbol_match: &'static str,
    pub dwarf_available: bool,
    executable: Option<ExecutableMetadata>,
    missing_range_details: Vec<Missing>,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Default, Deserialize)]
struct CoreMetadata {
    #[serde(default)]
    modules: Vec<Value>,
    coverage: Option<Coverage>,
    executable: Option<ExecutableMetadata>,
}

struct Segment {
    start: u64,
    end: u64,
    offset: u64,
    size: u64,
    executable: bool,
    flags: u32,
}

struct Thread {
    stop_signal: u16,
    regs: Registers,
    general: std::collections::BTreeMap<String, String>,
    fp: Option<Vec<u8>>,
    frames: OnceLock<Vec<OfflineFrame>>,
    frame_metadata: OnceLock<Vec<Value>>,
}

#[derive(Clone)]
pub(super) struct SnapshotSelection {
    pub id: String,
    pub timestamp: Value,
    pub tid: Option<i32>,
    pub frame_limit: usize,
    pub thread_limit: Option<usize>,
}

pub(super) struct Target {
    pub(super) last_snapshot: Mutex<Option<SnapshotSelection>>,
    id: String,
    pid: Option<i32>,
    file: File,
    segments: Vec<Segment>,
    threads: BTreeMap<i32, Thread>,
    image: Option<OfflineImage>,
    dwarf: Option<OnceLock<std::result::Result<Option<DwarfImage>, String>>>,
    btf: std::sync::RwLock<Option<Btf>>,
    pub(super) attached_dwarf: std::sync::RwLock<Vec<AttachedDwarf>>,
    architecture: &'static str,
    executable: Option<ExecutableMetadata>,
    debug_image: Option<DebugImage>,
    elf_budget: Arc<ElfBudget>,
    modules: Vec<Value>,
    file_modules: Vec<Module>,
    file_page: u64,
    entry: Option<u64>,
    use_recorded_symbols: bool,
    shared_images: Mutex<images::SharedImages>,
    pub(super) warnings: Vec<Diagnostic>,
}

fn uint(bytes: &[u8], offset: usize, width: usize) -> u64 {
    let mut word = [0; 8];
    word[..width].copy_from_slice(&bytes[offset..offset + width]);
    u64::from_le_bytes(word)
}

pub(super) fn decompress(source: impl Read) -> Result<File> {
    let mut decoder = zstd::stream::read::Decoder::new(source)?;
    decoder.window_log_max(27)?;
    let mut output = tempfile::tempfile()?;
    let mut buffer = vec![0; 256 * 1024];
    let mut offset = 0_u64;
    let mut stored = 0;
    loop {
        let mut len = 0;
        while len < buffer.len() {
            let count = decoder.read(&mut buffer[len..])?;
            if count == 0 {
                break;
            }
            len += count;
        }
        if len == 0 {
            break;
        }
        let bytes = &buffer[..len];
        if bytes.iter().any(|&byte| byte != 0) {
            stored += len as u64;
            if stored > MAX_STAGED_BYTES {
                return Err(error("decompressed core exceeds the staging byte limit"));
            }
            output.write_all(bytes)?;
        } else {
            output.seek_relative(len as i64)?;
        }
        offset += len as u64;
    }
    output.set_len(offset)?;
    Ok(output)
}

pub(super) fn open_path(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(error("expected a regular ELF core file"));
    }
    let mut magic = [0; 4];
    file.read_exact_at(&mut magic, 0)?;
    if magic == *b"\x7fELF" {
        Ok(file)
    } else {
        decompress(file)
    }
}

enum DebugIdentity<'a> {
    BuildId(&'a [u8]),
    SharedModule(Option<&'a [u8]>),
}

struct DebugImage {
    path: PathBuf,
    file: ElfFile,
}

impl DebugImage {
    fn parse(&self) -> Option<ElfObject<'_>> {
        self.file.parse().ok()
    }

    fn parsed(&self) -> Option<crate::symbols::ParsedDebug<'_, &ElfFile>> {
        Some((&self.path, self.parse()?))
    }

    fn load(
        path: PathBuf,
        identity: DebugIdentity<'_>,
        architecture: object::Architecture,
        crc: Option<u32>,
        budget: Arc<ElfBudget>,
    ) -> Result<Self> {
        let file = ElfFile::open(&path, budget)?;
        let debug = file.parse()?;
        let found = debug.build_id()?;
        let matches = match identity {
            DebugIdentity::BuildId(expected) => found == Some(expected),
            DebugIdentity::SharedModule(expected) => {
                crate::modules::is_executable_module(&debug)
                    && (debug.symbol_table().is_some() || debug.has_debug_symbols())
                    && match (expected, found) {
                        (Some(expected), Some(found)) => expected == found,
                        _ => crc.is_some(),
                    }
            }
        };
        if !matches || debug.architecture() != architecture || !debug.is_little_endian() {
            return Err(Self::mismatch());
        }
        if let Some(expected) = crc
            && file.crc()? != expected
        {
            return Err(Self::mismatch());
        }
        Ok(Self { path, file })
    }

    fn mismatch() -> Box<dyn std::error::Error + Send + Sync> {
        Diagnostic::new(
            "SYMBOL_ID_MISMATCH",
            "The debug symbol file does not match the executable build ID or debuglink checksum",
            None,
        )
        .into()
    }
}

impl Target {
    pub fn open(
        id: String,
        file: File,
        symbols: CoreSymbols,
        use_recorded_symbols: bool,
    ) -> Result<(Self, CoreInfo)> {
        let file_len = file.metadata()?.len();
        let mut header = [0; 64];
        file.read_exact_at(&mut header, 0)?;
        if &header[..7] != b"\x7fELF\x02\x01\x01"
            || uint(&header, 16, 2) != u64::from(elf::ET_CORE.0)
        {
            return Err(error("expected a little-endian 64-bit ELF core"));
        }
        let machine = elf::Machine(uint(&header, 18, 2) as u16);
        let (architecture, object_arch) = match machine {
            elf::EM_X86_64 => ("x86_64", object::Architecture::X86_64),
            elf::EM_AARCH64 => ("aarch64", object::Architecture::Aarch64),
            _ => return Err(error("unsupported ELF core architecture")),
        };
        if architecture != regs::ARCH {
            return Err(error(format!(
                "open this {architecture} core with the {architecture} debugger"
            )));
        }
        let phoff = uint(&header, 32, 8);
        let phsize = uint(&header, 54, 2);
        let mut phnum = uint(&header, 56, 2);
        if phnum == u64::from(elf::PN_XNUM) {
            let mut sh0 = [0; 64];
            file.read_exact_at(&mut sh0, uint(&header, 40, 8))?;
            phnum = uint(&sh0, 44, 4);
        }
        if (phnum != 0 && phsize != 56)
            || phnum > 262_144
            || (phnum != 0
                && phoff
                    .checked_add(phsize * phnum)
                    .is_none_or(|end| end > file_len))
        {
            return Err(error("invalid or oversized ELF core program header table"));
        }
        let mut target = Self {
            last_snapshot: Mutex::default(),
            id: id.clone(),
            pid: None,
            file,
            segments: Vec::new(),
            threads: BTreeMap::new(),
            image: None,
            dwarf: None,
            btf: Default::default(),
            attached_dwarf: Default::default(),
            architecture,
            executable: None,
            debug_image: None,
            elf_budget: Arc::default(),
            modules: Vec::new(),
            file_modules: Vec::new(),
            file_page: 4096,
            entry: None,
            use_recorded_symbols,
            shared_images: Mutex::default(),
            warnings: Vec::new(),
        };
        let mut entry = None;
        let mut metadata = None;
        let mut notes_remaining = MAX_NOTES;
        let mut note_tid = None;
        let mut headers = vec![0; (phsize * phnum) as usize];
        if !headers.is_empty() {
            target.file.read_exact_at(&mut headers, phoff)?;
        }
        for row in headers.chunks_exact(56) {
            let kind = elf::ProgramType(uint(row, 0, 4) as u32);
            let offset = uint(row, 8, 8);
            let size = uint(row, 32, 8);
            match kind {
                elf::PT_LOAD => {
                    if size != 0 && offset.checked_add(size).is_none_or(|end| end > file_len) {
                        return Err(error("truncated ELF core load segment"));
                    }
                    let start = uint(row, 16, 8);
                    let mapped = uint(row, 40, 8);
                    let end = start
                        .checked_add(mapped)
                        .ok_or_else(|| error("ELF core mapping overflows"))?;
                    if size > mapped {
                        return Err(error("ELF core segment exceeds its virtual mapping"));
                    }
                    if mapped != 0 {
                        target.segments.push(Segment {
                            start,
                            end,
                            offset,
                            size,
                            executable: uint(row, 4, 4) & 1 != 0,
                            flags: uint(row, 4, 4) as u32,
                        });
                    }
                }
                elf::PT_NOTE if size != 0 => {
                    let notes = if offset.checked_add(size).is_none_or(|end| end > file_len) {
                        Err(error("truncated ELF core note segment"))
                    } else {
                        target.read_notes(
                            offset,
                            size,
                            &mut notes_remaining,
                            &mut entry,
                            &mut metadata,
                            &mut note_tid,
                        )
                    };
                    if let Err(issue) = notes {
                        note_tid = None;
                        target.note_warning(issue);
                    }
                }
                _ => {}
            }
        }
        target.segments.sort_unstable_by_key(|s| s.start);
        if target
            .segments
            .windows(2)
            .any(|pair| pair[0].end > pair[1].start)
        {
            return Err(error("ELF core contains overlapping memory mappings"));
        }
        target.entry = entry;
        for module in &mut target.file_modules {
            for mapping in &mut module.maps {
                let first = target
                    .segments
                    .partition_point(|segment| segment.end <= mapping.start);
                if target.segments[first..]
                    .iter()
                    .take_while(|segment| segment.start < mapping.end)
                    .any(|segment| segment.executable)
                {
                    mapping.perms = "r-x".into();
                }
            }
        }
        let metadata = metadata.unwrap_or_default();
        let coverage = metadata.coverage.unwrap_or_else(|| {
            let mut coverage = Coverage::default();
            for segment in &target.segments {
                if segment.start + segment.size < segment.end {
                    coverage.missing(segment.start + segment.size, segment.end, "not_stored");
                }
            }
            coverage
        });
        let mut executable = metadata.executable;
        if !metadata.modules.is_empty() {
            for mut item in metadata.modules {
                if let Some(original) = target
                    .modules
                    .iter_mut()
                    .find(|original| original["path"] == item["path"])
                {
                    item["mappings"] = original["mappings"].take();
                    *original = item;
                } else {
                    target.modules.push(item);
                }
            }
        }
        if use_recorded_symbols
            && executable.is_none()
            && let Some((module, _)) = entry.and_then(|entry| target.mapped_file(entry))
            && let Some(path) = module
                .path()
                .to_str()
                .filter(|path| Path::new(path).is_absolute())
        {
            let build_id = target
                .modules
                .iter()
                .find(|info| info["path"].as_str() == Some(path))
                .and_then(|info| info["build_id"].as_str())
                .map(str::to_owned);
            executable = Some(ExecutableMetadata {
                path: path.into(),
                build_id,
                debug_symbols: None,
            });
        }
        let mut warnings = coverage.warnings();
        warnings.append(&mut target.warnings);
        if target.threads.is_empty() {
            warnings.push(Diagnostic::new(
                "NO_THREAD_REGISTERS",
                "No captured thread registers are available in this core",
                None,
            ));
        }
        let mut symbol_match = "not_provided";
        if let Some(path) = symbols.executable {
            match target.load_symbols(
                path,
                symbols.debug_symbols,
                entry,
                object_arch,
                None,
                &mut warnings,
            ) {
                Ok(()) => symbol_match = "matched",
                Err(issue)
                    if issue
                        .downcast_ref::<Diagnostic>()
                        .is_some_and(|d| d.code == "EXECUTABLE_UNVERIFIED") =>
                {
                    symbol_match = "unavailable";
                    warnings.push(issue.downcast::<Diagnostic>().map(|d| *d).unwrap());
                }
                Err(issue) => return Err(issue),
            }
        } else if use_recorded_symbols && let Some(executable) = &executable {
            match target.load_symbols(
                executable.path.clone(),
                symbols.debug_symbols.clone(),
                entry,
                object_arch,
                Some(executable),
                &mut warnings,
            ) {
                Ok(()) => symbol_match = "matched",
                Err(error) if symbols.debug_symbols.is_none() => {
                    symbol_match = "unavailable";
                    warnings.push(Diagnostic::new(
                        "EXECUTABLE_UNAVAILABLE",
                        error.to_string(),
                        Some("Supply a matching executable to core_open."),
                    ));
                }
                Err(error) => return Err(error),
            }
        } else if symbols.debug_symbols.is_some() {
            return Err(error(
                "a verified executable is required for separate debug symbols",
            ));
        }
        if target.dwarf.is_none() {
            warnings.push(Diagnostic::new(
                "NO_DWARF",
                "No verified DWARF image is available",
                Some("Supply matching debug symbols, or define layouts with m.struct. See docs({section: 'core'})."),
            ));
        }
        target.warnings = warnings.clone();
        let info = CoreInfo {
            target_id: id,
            architecture,
            threads: target.threads.len(),
            captured_bytes: target
                .segments
                .iter()
                .map(|s| u128::from(s.size))
                .sum::<u128>()
                .to_string(),
            mapped_bytes: target
                .segments
                .iter()
                .map(|s| u128::from(s.end - s.start))
                .sum::<u128>()
                .to_string(),
            symbol_match,
            dwarf_available: target.dwarf.is_some(),
            executable: target.executable.clone().or(executable),
            missing_range_details: coverage.missing,
            warnings,
        };
        Ok((target, info))
    }

    fn load_symbols(
        &mut self,
        path: std::path::PathBuf,
        debug_symbols: Option<std::path::PathBuf>,
        entry: Option<u64>,
        object_arch: object::Architecture,
        recorded: Option<&ExecutableMetadata>,
        warnings: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let file = ElfFile::open(&path, self.elf_budget.clone())?;
        let obj = file.parse()?;
        if obj.architecture() != object_arch
            || !obj.is_little_endian()
            || !crate::modules::is_executable_module(&obj)
        {
            return Err(error("executable ELF is incompatible with the core"));
        }
        let bias = if let Some(at_entry) = entry {
            at_entry
                .checked_sub(obj.entry())
                .ok_or_else(|| error("executable entry does not match the core"))?
        } else if obj.kind() == object::ObjectKind::Executable {
            0
        } else {
            let mapped_path = recorded.map_or(path.as_path(), |image| &image.path);
            let bias = self
                .file_modules
                .iter()
                .find(|module| module.path() == mapped_path)
                .and_then(|module| {
                    crate::modules::Layout::from_segments(
                        crate::modules::load_segments(&obj).collect(),
                        module,
                        self.file_page,
                    )
                    .ok()
                })
                .and_then(|layout| {
                    let [instance] = layout.instances.as_slice() else {
                        return None;
                    };
                    u64::try_from(instance.bias).ok()
                });
            bias.ok_or_else(|| {
                Diagnostic::new(
                    "EXECUTABLE_UNVERIFIED",
                    "Core has no AT_ENTRY or unique file mapping for the executable",
                    None,
                )
            })?
        };
        let note = obj
            .section_by_name(".note.gnu.build-id")
            .filter(|note| note.address() != 0)
            .ok_or_else(|| error("executable has no mapped GNU build ID note"))?;
        let build_id = obj
            .build_id()?
            .ok_or_else(|| error("executable has no GNU build ID"))?;
        let build_id_hex = crate::modules::id_hex(build_id);
        let recorded_id = recorded.and_then(|image| image.build_id.as_deref());
        if recorded_id.is_some_and(|recorded| recorded != build_id_hex) {
            return Err(Diagnostic::new(
                "SYMBOL_ID_MISMATCH",
                "Executable GNU build ID does not match the saved core",
                None,
            )
            .into());
        }
        let note_address = bias
            .checked_add(note.address())
            .ok_or_else(|| error("build ID address overflow"))?;
        if !(1..=4096).contains(&note.size()) {
            return Err(error("invalid GNU build ID note length"));
        }
        let expected = note.data()?;
        let mut observed = vec![0; expected.len()];
        match self.read_at(note_address, &mut observed) {
            Ok(()) if observed == expected => {}
            Ok(()) => {
                return Err(Diagnostic::new(
                    "SYMBOL_ID_MISMATCH",
                    "Executable GNU build ID does not match the core",
                    None,
                )
                .into());
            }
            Err(error)
                if error.is::<MissingMemory>() && recorded_id == Some(build_id_hex.as_str()) =>
            {
                warnings.push(Diagnostic::new("BUILD_ID_FROM_CAPTURE", "Executable identity matched the capture metadata. The core does not contain the in-memory build ID note.", None));
            }
            Err(issue) if issue.is::<MissingMemory>() => {
                return Err(Diagnostic::new(
                    "EXECUTABLE_UNVERIFIED",
                    "Core does not contain the executable GNU build ID note",
                    None,
                )
                .into());
            }
            Err(issue) => return Err(issue),
        }

        let load_debug = |path, crc| {
            DebugImage::load(
                path,
                DebugIdentity::BuildId(build_id),
                object_arch,
                crc,
                self.elf_budget.clone(),
            )
        };
        let has_dwarf = |obj: &ElfObject<'_>| obj.section_by_name(".debug_info").is_some();
        let debug = if let Some(path) = debug_symbols {
            Some(load_debug(path, None)?)
        } else if !has_dwarf(&obj) {
            crate::symbols::debug_candidates(None, &path, &obj)
                .into_iter()
                .find_map(|(path, crc)| load_debug(path, crc).ok())
        } else {
            None
        };
        let dwarf_available = match &debug {
            Some(debug) => debug.parse().as_ref().is_some_and(has_dwarf),
            None => has_dwarf(&obj),
        };
        self.image = Some(OfflineImage::new(file, bias));
        self.executable = Some(ExecutableMetadata {
            path,
            build_id: Some(build_id_hex),
            debug_symbols: debug.as_ref().map(|file| file.path.clone()),
        });
        self.dwarf = dwarf_available.then(OnceLock::new);
        self.debug_image = debug;
        Ok(())
    }

    fn main_dwarf(&self) -> Result<Option<&DwarfImage>> {
        let Some(cache) = &self.dwarf else {
            return Ok(None);
        };
        let cached = cache.get_or_init(|| {
            let load = || {
                let image = self.image.as_ref().unwrap();
                let (object, path) = match &self.debug_image {
                    Some(debug) => (debug.file.parse()?, &debug.path),
                    None => (image.parse()?, &self.executable.as_ref().unwrap().path),
                };
                DwarfImage::load(
                    &object,
                    image.bias(),
                    path.clone(),
                    crate::symbols::DEBUG_LIMIT,
                )
            };
            load().map_err(|issue| issue.to_string())
        });
        cached
            .as_ref()
            .map(Option::as_ref)
            .map_err(|issue| error(issue.clone()))
    }

    fn note_warning(&mut self, issue: impl std::fmt::Display) {
        if self.warnings.len() < 16 {
            self.warnings.push(Diagnostic::new(
                "CORE_NOTE_UNAVAILABLE",
                issue.to_string(),
                None,
            ));
        }
    }

    fn read_notes(
        &mut self,
        mut offset: u64,
        size: u64,
        remaining: &mut u64,
        entry: &mut Option<u64>,
        metadata: &mut Option<CoreMetadata>,
        note_tid: &mut Option<i32>,
    ) -> Result<()> {
        let end = offset + size;
        while end - offset >= 12 {
            *remaining = remaining
                .checked_sub(12)
                .ok_or_else(|| error("ELF core notes exceed the parsing budget"))?;
            let mut header = [0; 12];
            self.file.read_exact_at(&mut header, offset)?;
            if header == [0; 12] {
                break;
            }
            let name_len = uint(&header, 0, 4);
            let desc_len = uint(&header, 4, 4);
            let kind = elf::NoteType(uint(&header, 8, 4) as u32);
            let name_offset = offset + 12;
            let desc_offset = name_offset
                .checked_add(name_len.next_multiple_of(4))
                .ok_or_else(|| error("ELF core note offset overflows"))?;
            offset = desc_offset
                .checked_add(desc_len.next_multiple_of(4))
                .filter(|&next| next <= end)
                .ok_or_else(|| error("truncated ELF core note"))?;
            if name_len != 5 && name_len != 6 {
                continue;
            }
            let mut owner = [0; 6];
            self.file
                .read_exact_at(&mut owner[..name_len as usize], name_offset)?;
            let aidbg = name_len == 6 && owner == *b"AIDBG\0" && kind.0 == 1 && metadata.is_none();
            let pac = self.architecture == "aarch64"
                && name_len == 6
                && owner == *b"LINUX\0"
                && kind.0 == regs::NT_ARM_PAC_MASK
                && desc_len == 16;
            let core = &owner[..name_len as usize] == b"CORE\0";
            let read_len = if core {
                match kind {
                    elf::NT_FILE | elf::NT_AUXV => desc_len,
                    elf::NT_PRPSINFO => desc_len.min(28),
                    elf::NT_PRSTATUS => {
                        *note_tid = None;
                        desc_len.min(1024)
                    }
                    elf::NT_FPREGSET if note_tid.is_some() && desc_len <= 4096 => desc_len,
                    _ => continue,
                }
            } else if aidbg || pac {
                desc_len
            } else {
                continue;
            };
            let Some(left) = remaining.checked_sub(read_len) else {
                self.note_warning("ELF core note exceeds the remaining parsing budget");
                continue;
            };
            *remaining = left;
            let mut desc = vec![0; read_len as usize];
            self.file.read_exact_at(&mut desc, desc_offset)?;
            let result = if aidbg {
                serde_json::from_slice(&desc)
                    .map(|data| *metadata = Some(data))
                    .map_err(Into::into)
            } else if pac {
                if let Some(thread) = note_tid.and_then(|tid| self.threads.get_mut(&tid)) {
                    thread.regs.set_instruction_pac_mask(uint(&desc, 8, 8));
                }
                Ok(())
            } else {
                self.read_core_note(kind, desc, entry, note_tid)
            };
            if let Err(issue) = result {
                self.note_warning(issue);
            }
        }
        Ok(())
    }

    fn read_core_note(
        &mut self,
        kind: elf::NoteType,
        desc: Vec<u8>,
        entry: &mut Option<u64>,
        note_tid: &mut Option<i32>,
    ) -> Result<()> {
        match kind {
            elf::NT_FILE => self.read_file_note(&desc)?,
            elf::NT_PRPSINFO if desc.len() >= 28 => {
                self.pid = i32::try_from(uint(&desc, 24, 4))
                    .ok()
                    .filter(|&pid| pid > 0);
            }
            elf::NT_FPREGSET => {
                if let Some(thread) = note_tid.and_then(|tid| self.threads.get_mut(&tid)) {
                    thread.fp = Some(desc);
                }
            }
            elf::NT_PRSTATUS => {
                let tid = uint(
                    desc.get(..36)
                        .ok_or_else(|| error("truncated NT_PRSTATUS note"))?,
                    32,
                    4,
                ) as i32;
                if tid <= 0 || self.threads.len() >= 4096 || self.threads.contains_key(&tid) {
                    return Err(error("invalid, duplicate or excessive core thread ID"));
                }
                let regs = core_registers(&desc)?;
                self.threads.insert(
                    tid,
                    Thread {
                        stop_signal: uint(&desc, 12, 2) as u16,
                        regs,
                        general: regs::general_from_bytes(&desc[112..])?,
                        fp: None,
                        frames: OnceLock::new(),
                        frame_metadata: OnceLock::new(),
                    },
                );
                *note_tid = Some(tid);
            }
            elf::NT_AUXV => {
                for pair in desc.chunks_exact(16) {
                    match uint(pair, 0, 8) {
                        0 => break,
                        9 => {
                            *entry = Some(uint(pair, 8, 8));
                            break;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn read_file_note(&mut self, note: &[u8]) -> Result<()> {
        if note.len() < 16 {
            return Err(error("truncated NT_FILE metadata"));
        }
        let count = usize::try_from(uint(note, 0, 8))?;
        let page = uint(note, 8, 8);
        let (records, paths) = note[16..]
            .split_at_checked(
                count
                    .checked_mul(24)
                    .ok_or_else(|| error("invalid NT_FILE count"))?,
            )
            .ok_or_else(|| error("truncated NT_FILE table"))?;
        if !page.is_power_of_two() || page > 2 * 1024 * 1024 {
            return Err(error("invalid NT_FILE page size"));
        }
        self.file_page = page;
        let mut names: BTreeMap<&[u8], Vec<Mapping>> = BTreeMap::new();
        for (record, path) in records.chunks_exact(24).zip(paths.split(|byte| *byte == 0)) {
            let start = uint(record, 0, 8);
            let end = uint(record, 8, 8);
            let offset = uint(record, 16, 8).checked_mul(page);
            if let Some(offset) = offset.filter(|_| start < end && !path.is_empty()) {
                names.entry(path).or_default().push(Mapping {
                    start,
                    end,
                    offset,
                    perms: "r--".into(),
                });
            }
        }
        for (path, maps) in names {
            self.modules.push(json!({
                "path": String::from_utf8_lossy(path),
                "mappings": maps.iter().map(|map| json!({
                    "start": hex(map.start), "end": hex(map.end), "offset": hex(map.offset),
                })).collect::<Vec<_>>(),
            }));
            self.file_modules.push(Module {
                backing: Backing {
                    major: 0,
                    minor: 0,
                    inode: 0,
                    path: path.to_vec(),
                },
                maps,
            });
        }
        Ok(())
    }

    pub(super) fn attach_btf(&self, path: &Path) -> Result<Value> {
        let btf = Btf::open(path, self.architecture, self.elf_budget.clone())?;
        let info = btf.info();
        *self.btf.write().unwrap() = Some(btf);
        Ok(info)
    }

    pub(super) fn btf_type(&self, name: &str) -> Result<Graph> {
        self.btf.read().unwrap().as_ref()
            .ok_or_else(|| error("no BTF file is loaded; use core_open with btf or call dbg.attachBtf"))?
            .graph(name)
    }

    pub(super) fn btf_type_by_id(&self, id: u32, source: &str) -> Result<Graph> {
        self.btf.read().unwrap().as_ref()
            .ok_or_else(|| error("no BTF file is loaded"))?
            .graph_by_id(id, source)
    }

    pub(super) fn read_at(&self, mut address: u64, mut output: &mut [u8]) -> Result<()> {
        while !output.is_empty() {
            let index = self
                .segments
                .partition_point(|segment| segment.start <= address);
            let mapping = index
                .checked_sub(1)
                .and_then(|index| self.segments.get(index));
            let Some(segment) = mapping.filter(|m| address - m.start < m.size) else {
                return Err(Box::new(MissingMemory(address)));
            };
            let delta = address - segment.start;
            let count = (segment.size - delta).min(output.len() as u64) as usize;
            self.file
                .read_exact_at(&mut output[..count], segment.offset + delta)?;
            address += count as u64;
            output = &mut output[count..];
        }
        Ok(())
    }

    fn frames_for(&self, tid: i32) -> Option<&[OfflineFrame]> {
        let thread = self.threads.get(&tid)?;
        Some(thread.frames.get_or_init(|| {
            let maps = self
                .segments
                .iter()
                .filter(|s| s.executable)
                .map(|s| Mapping {
                    start: s.start,
                    end: s.end,
                    offset: 0,
                    perms: "r-x".into(),
                })
                .collect();
            let module = Module {
                backing: Backing {
                    major: 0,
                    minor: 0,
                    inode: 0,
                    path: Vec::new(),
                },
                maps,
            };
            offline_frames(
                self,
                |lookup| {
                    let image = self.image_at(lookup)?;
                    let link = image.link(lookup)?;
                    Some((image, link))
                },
                thread.regs,
                &[module],
            )
        }))
    }

    fn frame(&self, handle: &str) -> Option<&OfflineFrame> {
        let (id, location) = handle.split_once(':')?;
        if id != self.id {
            return None;
        }
        let (tid, index) = location.split_once(':')?;
        self.frames_for(tid.parse().ok()?)?
            .get(index.parse::<usize>().ok()?)
    }

    pub(super) fn session_types(
        &self,
        pattern: &str,
        name_match: crate::symbols::inspect::type_graph::TypeNameMatch,
        include_functions: bool,
        offset: usize,
        limit: usize,
        deadline: Instant,
        module_filter: Option<&str>,
    ) -> Result<Vec<(String, crate::symbols::inspect::type_graph::Graph)>> {
        let mut result = Vec::new();
        let mut skip = offset;
        let main = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        let mut images = self
            .attached_dwarf
            .read()
            .unwrap()
            .iter()
            .rev()
            .map(|dwarf| dwarf.image.clone())
            .collect::<Vec<_>>();
        images.extend(self.main_dwarf()?.cloned());
        for module in &self.file_modules {
            if module_filter.is_some_and(|filter| !crate::symbols::path_matches(module, filter)) {
                continue;
            }
            if self.dwarf.is_some() && main.is_some_and(|main| std::ptr::eq(main, module)) {
                continue;
            }
            if let Some(address) = module.maps.first().map(|map| map.start)
                && let Some(image) = self.image_at(address)
                && let Some(dwarf) = image.dwarf(self)?
            {
                images.push(dwarf);
            }
        }
        for dwarf in images {
            if module_filter
                .is_some_and(|filter| !crate::symbols::matches_module_path(&dwarf.path, filter))
            {
                continue;
            }
            let (rows, matched) = dwarf.type_graphs(
                pattern,
                name_match,
                include_functions,
                skip,
                limit.saturating_sub(result.len()),
                deadline,
            )?;
            skip = skip.saturating_sub(matched);
            for row in rows {
                if !result.contains(&row) {
                    result.push(row);
                }
            }
            if result.len() >= limit {
                break;
            }
        }
        Ok(result)
    }

    pub(super) fn session_pid(&self) -> i32 {
        self.pid.or_else(|| self.default_tid()).unwrap_or_default()
    }

    pub(super) fn infer_dwarf_bias(&self, debug: &ElfObject<'_>, path: &Path) -> Result<u64> {
        let build_id = debug.build_id()?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let basename = name.strip_suffix(".debug").unwrap_or(name);
        let mut matches = std::collections::BTreeSet::new();
        for module in &self.file_modules {
            let module_path = module.path();
            if build_id.is_none() && module_path.file_name().is_none_or(|name| name != basename) {
                continue;
            }
            for mapping in module.maps.iter().filter(|mapping| mapping.executable()) {
                let Some(image) = self.image_at(mapping.start) else {
                    continue;
                };
                let Ok(object) = image.parse() else {
                    continue;
                };
                if build_id.is_some() && object.build_id()? != build_id {
                    continue;
                }
                matches.insert((module_path.clone(), image.bias()));
            }
        }
        unique_bias(&matches.into_iter().collect::<Vec<_>>())
    }

    fn attached_frame(&self, address: u64) -> Option<(AttachedDwarf, u64)> {
        self.attached_dwarf
            .read()
            .unwrap()
            .iter()
            .rev()
            .find_map(|dwarf| Some((dwarf.clone(), dwarf.link_address(address)?)))
    }

    fn missing_thread(&self) -> Box<dyn std::error::Error + Send + Sync> {
        if self.threads.is_empty() {
            error("NotSupport: core has no captured thread registers")
        } else {
            error("thread no longer exists")
        }
    }

    pub(super) fn raw_snapshot_frames(&self, tid: i32, limit: usize) -> Result<Value> {
        let thread = self
            .threads
            .get(&tid)
            .ok_or_else(|| self.missing_thread())?;
        let mut pc = thread.regs.get(regs::PC)?;
        let mut sp = thread.regs.get(regs::SP)?;
        let mut fp = thread.regs.get(regs::FP).ok();
        let mut frames = Vec::new();
        for index in 0..limit {
            if pc == 0 {
                break;
            }
            frames.push(json!({"pc":hex(pc),"lookupPc":hex(pc-u64::from(index>0)), "sp":hex(sp),"fp":fp.map(hex),"unwindMethod":if index==0 {"registers"} else {"frame_pointer"}}));
            let Some(record) = fp.filter(|at| *at >= sp && *at % 8 == 0) else {
                break;
            };
            let Some(after) = record.checked_add(16) else {
                break;
            };
            let (Ok(previous), Ok(ret)) = (self.read_word(record, 8), self.read_word(after - 8, 8))
            else {
                break;
            };
            if previous != 0 && previous < after {
                break;
            }
            pc = ret & !thread.regs.instruction_pac_mask();
            sp = after;
            fp = Some(previous);
        }
        Ok(json!(frames))
    }

    pub(super) fn session_registers(&self, tid: i32, full: bool) -> Result<Value> {
        let thread = self
            .threads
            .get(&tid)
            .ok_or_else(|| self.missing_thread())?;
        let mut registers = serde_json::to_value(&thread.general)?;
        if full {
            regs::add_vectors(
                &mut registers,
                thread.fp.as_deref().ok_or_else(|| {
                    error("NotSupport: core has no floating-point registers for this thread")
                })?,
            )?;
        }
        Ok(registers)
    }

    pub(super) fn session_frames(&self, tid: i32, limit: usize) -> Result<Value> {
        let frames = self.frames_for(tid).ok_or_else(|| self.missing_thread())?;
        let metadata = self.frame_metadata(tid)?;
        let deadline = Instant::now() + std::time::Duration::from_millis(750);
        Ok(json!(
            frames
                .iter()
                .zip(metadata)
                .take(limit)
                .map(|(frame, site)| {
                    let values = self
                        .session_frame_values(frame, deadline)
                        .unwrap_or(Value::Null);
                    let source = self
                        .attached_frame(frame.lookup_pc)
                        .and_then(|(dwarf, link)| dwarf.image.line(link).ok().flatten());
                    let inline_frames = if Instant::now() < deadline {
                        self.attached_frame(frame.lookup_pc)
                            .and_then(|(dwarf, link)| {
                                dwarf.image.inline_frames(link, deadline).ok()
                            })
                            .or_else(|| {
                                self.frame_dwarf(frame)
                                    .ok()?
                                    .inline_frames(frame.link?, deadline)
                                    .ok()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let mut row = json!(super::frame::SessionFrame::from_site(
                        site,
                        super::frame::FrameSymbols {
                            symbol_match: &site["symbolMatch"],
                            demangled_name: &site["demangledName"],
                            missing_debug_sections: &site["missingDebugSections"],
                        },
                        frame.regs,
                        frame.lookup_pc,
                        frame.method,
                        source,
                        inline_frames,
                    ));
                    for key in [
                        "locals",
                        "parameters",
                        "unavailableLocals",
                        "unavailableParameters",
                    ] {
                        row[key] = values[key].clone();
                    }
                    row
                })
                .collect::<Vec<_>>()
        ))
    }

    fn session_frame_values(&self, frame: &OfflineFrame, deadline: Instant) -> Result<Value> {
        if Instant::now() >= deadline {
            return Err(error("frame inspection deadline"));
        }
        if let Some((dwarf, link)) = self.attached_frame(frame.lookup_pc)
            && dwarf.uniform_bias().is_some()
        {
            let relocated = OfflineFrame {
                link: Some(link),
                ..*frame
            };
            return dwarf.image.frame_values(self, &relocated, 64, deadline);
        }
        self.frame_dwarf(frame)?
            .frame_values(self, frame, 64, deadline)
    }

    pub(super) fn session_variable_type(
        &self,
        tid: i32,
        index: usize,
        name: &str,
        local_only: bool,
        deadline: Instant,
    ) -> Result<Option<crate::symbols::inspect::type_graph::Graph>> {
        let Some(frame) = self.frames_for(tid).and_then(|frames| frames.get(index)) else {
            return Ok(None);
        };
        if let Some((dwarf, link)) = self.attached_frame(frame.lookup_pc)
            && let Some(graph) =
                dwarf
                    .image
                    .scoped_variable_type_graph(name, Some(link), local_only, deadline)?
        {
            return Ok(Some(graph));
        }
        if let Ok(dwarf) = self.frame_dwarf(frame)
            && let Some(local) =
                dwarf.scoped_variable_type_graph(name, frame.link, true, deadline)?
        {
            return Ok(Some(local));
        }
        if local_only {
            return Ok(None);
        }
        let mut found = None;
        if let Some(main) = self.main_dwarf()? {
            crate::symbols::inspect::collect_global_type(&mut found, main, name, deadline)?;
        }
        for module in &self.file_modules {
            let Some(image) = module.maps.first().and_then(|map| self.image_at(map.start)) else {
                continue;
            };
            if matches!(image, images::Image::Main(_)) {
                continue;
            }
            if let Some(dwarf) = image.dwarf(self)? {
                crate::symbols::inspect::collect_global_type(&mut found, &dwarf, name, deadline)?;
            }
        }
        Ok(found)
    }

    pub(super) fn session_top_values(&self, tid: i32, deadline: Instant) -> Result<Value> {
        let frame = self
            .frames_for(tid)
            .and_then(|frames| frames.first())
            .ok_or_else(|| error("thread has no captured frame"))?;
        self.session_frame_values(frame, deadline)
    }

    pub(super) fn session_mappings(&self) -> Value {
        json!(
            self.segments
                .iter()
                .map(|segment| {
                    let named = self.mapped_file(segment.start);
                    let mut prot = String::new();
                    for (flag, character) in [(4, 'r'), (2, 'w'), (1, 'x')] {
                        prot.push(if segment.flags & flag != 0 {
                            character
                        } else {
                            '-'
                        });
                    }
                    prot.push('p');
                    json!({"start":hex(segment.start), "end":hex(segment.end),
                "offset":hex(named.and_then(|(_, map)| map.file_offset(segment.start)).unwrap_or(0)),
                "prot":prot, "name":named.map(|(module, _)| module.path()).unwrap_or_default()})
                })
                .collect::<Vec<_>>()
        )
    }

    pub fn threads(&self) -> Value {
        Value::Array(self.threads.keys().map(|tid| json!({"tid": tid})).collect())
    }

    fn frame_metadata(&self, tid: i32) -> Result<&[Value]> {
        let frames = self
            .frames_for(tid)
            .ok_or_else(|| error("TID is absent from the core"))?;
        let metadata = self.threads[&tid].frame_metadata.get_or_init(|| {
            frames
                .iter()
                .enumerate()
                .map(|(index, frame)| {
                    let lookup = frame.lookup_pc;
                    let image = self.image_at(lookup);
                    let source = image
                        .as_ref()
                        .and_then(|image| image.line(self, image.link(lookup)?).ok().flatten());
                    let symbol_match = (|| {
                        let image = image.as_ref()?;
                        let link = image.link(lookup)?;
                        let primary = image.parse().ok()?;
                        let debug = image.debug(self).and_then(|debug| debug.parse());
                        crate::symbols::image_symbol_match(
                            &primary,
                            debug.as_ref(),
                            link,
                            lookup,
                            None,
                            true,
                        )
                    })();
                    let names = symbol_match
                        .as_ref()
                        .filter(|row| row["match"] != "nearest");
                    let missing_debug_sections = image.as_ref().and_then(|image| {
                        let primary = image.parse().ok()?;
                        let debug = image.debug(self).and_then(|debug| debug.parse());
                        Some(crate::symbols::missing_debug_sections(
                            &primary,
                            debug.as_ref(),
                        ))
                    });
                    json!({
                        "handle": format!("{}:{tid}:{index}", self.id),
                        "pc": hex(frame.pc), "function": names.map(|row| &row["name"]),
                        "demangledName": names.map(|row| &row["demangledName"]),
                        "symbolMatch": symbol_match,
                        "file": source.as_ref().map(|line| &line.file),
                        "line": source.as_ref().and_then(|line| line.line),
                        "column": source.as_ref().and_then(|line| line.column),
                        "missingDebugSections": missing_debug_sections,
                    })
                })
                .collect()
        });
        Ok(metadata)
    }

    fn frame_dwarf(&self, frame: &OfflineFrame) -> Result<DwarfImage> {
        if let Some(image) = self.image_at(frame.lookup_pc)
            && let Some(dwarf) = image.dwarf(self)?
        {
            return Ok(dwarf);
        }
        Err(Diagnostic::new(
            "NO_DWARF",
            "No verified DWARF image for this core frame",
            Some("Supply matching debug information for the frame's module."),
        )
        .into())
    }

    fn missing_memory(&self, address: u64) -> Diagnostic {
        Diagnostic::new(
            "CORE_MEMORY_MISSING",
            format!("Core has no bytes at {}", hex(address)),
            None,
        )
    }

    pub fn resolve(&self, address: u64) -> Result<Value> {
        let mapped = self.mapped_file(address);
        let mut warnings = self.warnings.clone();
        let Some(image) = self.image_at(address) else {
            let module = mapped.map(|(module, _)| module.identity(None));
            let file_offset = mapped
                .and_then(|(_, mapping)| mapping.file_offset(address))
                .map(hex);
            warnings.push(Diagnostic::new(
                "NO_SYMBOL_IMAGE",
                "No verified ELF covers this address",
                None,
            ));
            return Ok(json!({
                "runtime_address": hex(address), "module": module, "file_offset": file_offset,
                "elf_address": null, "symbol": null, "source_line": null, "warnings": warnings,
            }));
        };
        let obj = image.parse()?;
        let debug = image.debug(self).and_then(|debug| debug.parse());
        let missing = crate::symbols::missing_debug_sections(&obj, debug.as_ref());
        warnings.extend(missing.into_iter().map(|section| {
            Diagnostic::new(
                if section == ".symtab" {
                    "STRIPPED_SYMTAB"
                } else {
                    "STRIPPED_DWARF"
                },
                crate::symbols::stripped_issue(section),
                None,
            )
        }));
        let link = image
            .link(address)
            .ok_or_else(|| error("ELF address overflows"))?;
        let attached_source = match self.attached_frame(address) {
            Some((dwarf, link)) => dwarf.image.line(link)?,
            None => None,
        };
        let source = match attached_source {
            Some(source) => Some(source),
            None => image.line(self, link)?,
        };
        if source.is_none() {
            if image.debug(self).is_none() && !obj.has_debug_symbols() {
                warnings.push(Diagnostic::new(
                    "NO_DEBUG_FILE",
                    "No matching debug file is available for this module",
                    None,
                ));
            }
            warnings.push(Diagnostic::new(
                "NO_SOURCE_LINE",
                "No source line covers this address",
                None,
            ));
        }
        let debug_symbol = || {
            image
                .debug(self)
                .and_then(|debug| debug.parse())
                .as_ref()
                .and_then(|debug| crate::modules::text_symbol(debug, link))
        };
        let image_symbol = || crate::modules::text_symbol(&obj, link);
        let symbol = match image {
            images::Image::Main(_) => debug_symbol().or_else(image_symbol),
            images::Image::Shared(_, _) => image_symbol().or_else(debug_symbol),
        }
        .map(|(name, start)| json!({"name": name, "elf_address": hex(start)}));
        let module = mapped
            .map(|(module, _)| serde_json::to_value(module.identity(obj.build_id().ok().flatten())))
            .transpose()?
            .unwrap_or(serde_json::to_value(&self.executable)?);
        Ok(json!({
            "runtime_address": hex(address), "elf_address": hex(link),
            "file_offset": mapped.and_then(|(_, mapping)| mapping.file_offset(address)).map(hex),
            "module": module, "display": symbol.as_ref().and_then(|value| value["name"].as_str()),
            "symbol": symbol, "source_line": source, "warnings": warnings,
        }))
    }

    pub fn disassemble(
        &self,
        request: &crate::rpc::DisassembleRequest,
    ) -> Result<crate::disassembly::Window> {
        let address = request.address;
        let image = self.image_at(address);
        let object = image.as_ref().map(|image| image.parse()).transpose()?;
        let link = image.as_ref().and_then(|image| image.link(address));
        let entry =
            image
                .as_ref()
                .zip(object.as_ref())
                .zip(link)
                .and_then(|((image, object), link)| {
                    let (_, start) = crate::modules::text_symbol(object, link)?;
                    image.runtime(start)
                });
        let before = request.before.unwrap_or(4);
        let after = request.after.unwrap_or(8);
        if let Some(segment) = self.segments.iter().find(|segment| {
            segment.executable && address >= segment.start && address - segment.start < segment.size
        }) {
            let mapping = Mapping {
                start: segment.start,
                end: segment.end,
                offset: 0,
                perms: "r-x".into(),
            };
            return crate::disassembly::decode_window(
                self.architecture,
                address,
                before,
                after,
                request.start,
                &mapping,
                entry,
                "core",
                |anchor, buffer| {
                    let count =
                        (segment.size - (anchor - segment.start)).min(buffer.len() as u64) as usize;
                    self.read_at(anchor, &mut buffer[..count])?;
                    Ok(count)
                },
            );
        }
        if let Some(image) = image.as_ref()
            && let Some(link) = link
            && let Some(obj) = object.as_ref()
            && let Some(segment) = obj.segments().find(|segment| {
                matches!(segment.flags(), object::SegmentFlags::Elf { p_flags, .. } if (p_flags & elf::PF_X).0 != 0)
                    && link.checked_sub(segment.address()).is_some_and(|offset| offset < segment.file_range().1)
            }) {
            let start = image.runtime(segment.address()).ok_or_else(|| error("code address overflow"))?;
            let end = start.checked_add(segment.file_range().1).ok_or_else(|| error("code range overflow"))?;
            let mapping = Mapping {
                start, end, offset: segment.file_range().0, perms: "r-x".into(),
            };
            return crate::disassembly::decode_window(self.architecture, address, before, after, request.start, &mapping, entry, "executable", |anchor, buffer| {
                let count = (end - anchor).min(buffer.len() as u64) as usize;
                let file_offset = mapping.offset.checked_add(anchor - start)
                    .ok_or_else(|| error("executable offset overflow"))?;
                image.file().read_at(file_offset, &mut buffer[..count])?;
                Ok(count)
            });
        }
        Err(self.missing_memory(address).into())
    }

    pub(super) fn data_at(&self, address: u64, deadline: Instant) -> Option<Value> {
        let hit = self.symbol_at(address)?;
        let dwarf = self.image_at(address)?.dwarf(self).ok()??;
        crate::symbols::inspect::symbol_data_type(&dwarf, self, &hit, deadline)
    }

    pub(super) fn symbol_at(&self, address: u64) -> Option<Value> {
        let mapped = self.mapped_file(address);
        let mut module = mapped.map(|(module, _)| json!(module.identity(None)));
        let mut offset = None;
        if let Some(image) = self.image_at(address)
            && let Some(link) = image.link(address)
            && let Ok(primary) = image.parse()
        {
            if module.is_none() {
                module = self.executable.as_ref().map(|exe| json!(exe));
            }
            let debug = image.debug(self).and_then(|debug| debug.parse());
            if let Some(row) = crate::symbols::image_symbol_match(
                &primary,
                debug.as_ref(),
                link,
                address,
                module.as_ref(),
                false,
            ) {
                return Some(row);
            }
            let base = crate::modules::load_segments(&primary)
                .map(|segment| segment.address & !(self.file_page - 1))
                .min();
            offset = base.and_then(|base| link.checked_sub(base)).map(hex);
        }
        Some(crate::symbols::module_symbol_match(
            &hex(address),
            module.as_ref()?,
            offset.as_deref(),
        ))
    }

    fn address_symbol(&self, address: u64) -> Option<Value> {
        let image = self.image_at(address)?;
        let link = image.link(address)?;
        let find = |obj: &ElfObject<'_>| {
            crate::modules::text_symbol(obj, link)
                .or_else(|| crate::modules::data_symbol(obj, link))
                .map(|(name, start)| (name.to_owned(), start))
        };
        let primary = image.parse().ok()?;
        let (name, start) = image
            .debug(self)
            .and_then(|debug| debug.parse())
            .and_then(|debug| find(&debug))
            .or_else(|| find(&primary))?;
        let offset = link.checked_sub(start)?;
        let display = if offset == 0 {
            name.clone()
        } else {
            format!("{name}+{offset}")
        };
        Some(json!({"address": hex(address), "name": name, "offset": offset, "display": display}))
    }

    fn default_tid(&self) -> Option<i32> {
        if self.threads.len() == 1 {
            return self.threads.keys().next().copied();
        }
        let mut signaled = self
            .threads
            .iter()
            .filter(|(_, thread)| thread.stop_signal != 0);
        let tid = *signaled.next()?.0;
        signaled.next().is_none().then_some(tid)
    }

    pub fn inspect(
        &self,
        text: &str,
        handle: &str,
        deadline: Instant,
        expand: Option<crate::rpc::InspectExpansion>,
    ) -> Value {
        if Instant::now() >= deadline {
            return json!({"status": "limit_reached", "result": null, "code": "LIMIT_REACHED",
                "issue": "Core inspection deadline reached"});
        }
        let Some(frame) = self.frame(handle) else {
            return json!({"status": "invalid_frame", "result": null, "issue": "frame is absent from this core target", "code": "NO_FRAME_CONTEXT", "hint": "Select a current frame from dbg.frames(tid)."});
        };
        let mut images = Vec::new();
        if let Some((attached, link)) = self.attached_frame(frame.lookup_pc)
            && attached.uniform_bias().is_some()
        {
            images.push((attached.image.clone(), Some(link)));
        } else if let Ok(image) = self.frame_dwarf(frame) {
            images.push((image, frame.link));
        }
        let current = self.mapped_file(frame.lookup_pc).map(|(module, _)| module);
        let main = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        if !matches!(self.image_at(frame.lookup_pc), Some(images::Image::Main(_)))
            && let Ok(Some(image)) = self.main_dwarf()
        {
            images.push((image.clone(), None));
        }
        for module in &self.file_modules {
            if [current, main]
                .into_iter()
                .flatten()
                .any(|m| std::ptr::eq(module, m))
            {
                continue;
            }
            if Instant::now() >= deadline {
                return json!({"status":"limit_reached","result":null,"code":"LIMIT_REACHED","issue":"Core module search exceeded its capture budget"});
            }
            if let Some(image) = self.shared_image(module) {
                for &instance in &image.layout.instances {
                    if let Ok(Some(dwarf)) =
                        images::Image::Shared(image.clone(), instance).dwarf(self)
                    {
                        images.push((dwarf, None));
                    }
                }
            }
        }
        let mut report = if images.is_empty() {
            json!({"status":"no_dwarf","result":null,"code":"NO_DWARF","hint":"Supply matching executable and debug symbols."})
        } else {
            let views: Vec<_> = images.iter().map(|(image, pc)| (image, *pc)).collect();
            DwarfImage::inspect_images(text, self, frame.regs, frame.cfa, deadline, expand, &views)
        };
        let value = &mut report["result"];
        if Instant::now() < deadline
            && value["type"]["kind"] == "pointer"
            && let Some(address) = value["value"].as_str()
            && let Ok(address) = u64::from_str_radix(address.trim_start_matches("0x"), 16)
            && address != 0
            && let Some(symbol) = self.address_symbol(address)
        {
            value["symbol"] = symbol;
        }
        report
    }
}

impl UnwindMemory for Target {
    fn read_word(&self, address: u64, size: usize) -> Result<u64> {
        let mut bytes = [0; 8];
        let output = bytes
            .get_mut(..size)
            .filter(|b| !b.is_empty())
            .ok_or_else(|| error("invalid memory word size"))?;
        self.read_at(address, output)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

fn core_registers(desc: &[u8]) -> Result<Registers> {
    #[cfg(target_arch = "x86_64")]
    let order = [10, 12, 11, 5, 13, 14, 4, 19, 9, 8, 7, 6, 3, 2, 1, 0, 16];
    #[cfg(target_arch = "aarch64")]
    let order = std::array::from_fn::<_, 33, _>(|index| index);
    let mut registers = Registers::empty();
    for (dwarf, index) in order.into_iter().enumerate() {
        let offset = 112 + index * 8;
        let bytes = desc
            .get(offset..offset + 8)
            .ok_or_else(|| error("truncated NT_PRSTATUS registers"))?;
        registers.set(gimli::Register(dwarf as u16), Some(uint(bytes, 0, 8)));
    }
    Ok(registers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn decompress_preserves_zero_ranges_and_logical_length() -> Result<()> {
        let mut bytes = vec![0; 4 * 1024 * 1024 + 17];
        bytes[..4].copy_from_slice(b"head");
        bytes[2 * 1024 * 1024..][..4].copy_from_slice(b"body");
        let compressed = zstd::stream::encode_all(bytes.as_slice(), 1)?;
        let file = decompress(compressed.as_slice())?;
        let stat = file.metadata()?;
        assert_eq!(stat.len(), bytes.len() as u64);
        assert!(stat.blocks() * 512 < stat.len() / 2);
        let mut output = vec![0; bytes.len()];
        file.read_exact_at(&mut output, 0)?;
        assert_eq!(output, bytes);
        Ok(())
    }
}
