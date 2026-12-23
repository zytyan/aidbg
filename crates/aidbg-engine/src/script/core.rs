use crate::elf_inspect::{Inspection, Note, is_kernel_core};
mod images;
pub mod memory;

use super::{
    CoreSymbols,
    session::dwarf::{AttachedDwarf, unique_bias},
};
use crate::{
    Result,
    coredump::{Coverage, ExecutableMetadata, Missing},
    elf_file::{ElfBudget, ElfFile, ElfObject},
    error, hex,
    modules::{Backing, Mapping, Module},
    regs::{self, Registers},
    symbols::inspect::{
        offline::DwarfImage,
        type_graph::{Graph, btf::Btf},
    },
    unwind::{MissingMemory, OfflineFrame, OfflineImage, UnwindMemory, offline_frames},
};
use object::{Object, ObjectSection, ObjectSegment, elf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    pub warnings: Vec<aidbg_model::DiagnosticInfo>,
    elf: Value,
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
    frame_metadata: OnceLock<Vec<crate::script::frame::FrameSymbols>>,
}

#[derive(Clone)]
pub struct SnapshotSelection {
    pub id: String,
    pub timestamp: aidbg_model::JsInt,
    pub tid: Option<i32>,
    pub frame_limit: usize,
    pub thread_limit: Option<usize>,
}

pub struct Target {
    pub last_snapshot: Mutex<Option<SnapshotSelection>>,
    id: String,
    pid: Option<i32>,
    process_name: Option<String>,
    file: File,
    segments: Vec<Segment>,
    threads: BTreeMap<i32, Thread>,
    image: Option<OfflineImage>,
    dwarf: Option<OnceLock<std::result::Result<Option<DwarfImage>, String>>>,
    btf: std::sync::RwLock<Option<Btf>>,
    pub(crate) c_types: std::sync::RwLock<std::sync::Arc<super::session::target::cdef::Namespace>>,
    pub attached_dwarf: std::sync::RwLock<Vec<AttachedDwarf>>,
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
    expression_views: Mutex<inspect::FrameImages>,
    expression_images: OnceLock<Vec<DwarfImage>>,
    pub warnings: Vec<aidbg_model::DiagnosticInfo>,
    pub(crate) elf: Inspection,
    pub elf_summary: super::session::target::elf_report::Summary,
}

fn uint(bytes: &[u8], offset: usize, width: usize) -> u64 {
    let mut word = [0; 8];
    word[..width].copy_from_slice(&bytes[offset..offset + width]);
    u64::from_le_bytes(word)
}

pub fn decompress(source: impl Read, check: &impl Fn() -> Result<()>) -> Result<File> {
    let mut decoder = zstd::stream::read::Decoder::new(source)?;
    decoder.window_log_max(27)?;
    let mut output = tempfile::tempfile()?;
    let mut buffer = vec![0; 256 * 1024];
    let mut offset = 0_u64;
    let mut stored = 0;
    loop {
        let mut len = 0;
        while len < buffer.len() {
            check()?;
            let count = decoder.read(&mut buffer[len..])?;
            if count == 0 {
                break;
            }
            len += count;
        }
        if len == 0 {
            break;
        }
        if offset + len as u64 > MAX_STAGED_BYTES * 4 {
            return Err(error("decompressed core exceeds logical size limit"));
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

pub fn open_path(path: &Path, check: &impl Fn() -> Result<()>) -> Result<File> {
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
        decompress(file, check)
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
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "SYMBOL_ID_MISMATCH",
            "The debug symbol file does not match the executable build ID or debuglink checksum",
            None,
        )
        .into()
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
        let file = decompress(compressed.as_slice(), &|| Ok(()))?;
        let stat = file.metadata()?;
        assert_eq!(stat.len(), bytes.len() as u64);
        assert!(stat.blocks() * 512 < stat.len() / 2);
        let mut output = vec![0; bytes.len()];
        file.read_exact_at(&mut output, 0)?;
        assert_eq!(output, bytes);
        Ok(())
    }
}
impl Target {
    pub(crate) fn arch_name(&self) -> &'static str {
        self.architecture
    }
    pub(crate) fn executable_path(&self) -> Option<String> {
        self.executable
            .as_ref()
            .map(|m| m.path.display().to_string())
    }
}

mod open;

mod notes;

mod lookup;

mod frames;

mod inspect;
