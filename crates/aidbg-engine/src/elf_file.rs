use crate::{Result, error};
use object::ReadRef;
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io,
    ops::Range,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex},
};

const CACHE_BYTES: usize = 512 * 1024 * 1024;
const CACHE_RANGES: usize = 131_072;
const STRING_BLOCK: u64 = 4096;

// The budget applies to ranges read, regardless of their offsets or the ELF's logical size.
#[derive(Default)]
pub(crate) struct ElfBudget {
    used: Mutex<(usize, usize)>,
}

pub(crate) struct ElfFile {
    file: File,
    len: u64,
    ranges: RangeArena,
    budget: Arc<ElfBudget>,
    pub(crate) symbols: crate::symbols::index::Identity,
}

pub(crate) type ElfObject<'a> = object::File<'a, &'a ElfFile>;

impl ElfFile {
    pub(crate) fn open(path: &Path, budget: Arc<ElfBudget>) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(path)?;
        Self::from_file(file, budget)
    }

    pub(crate) fn from_file(file: File, budget: Arc<ElfBudget>) -> Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(error("expected a regular ELF file"));
        }
        Ok(Self {
            file,
            len: metadata.len(),
            ranges: RangeArena::default(),
            budget,
            symbols: Default::default(),
        })
    }

    pub(crate) fn parse(&self) -> object::Result<ElfObject<'_>> {
        object::File::parse(self)
    }

    pub(crate) fn read_at(&self, offset: u64, output: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(output, offset)
    }

    pub(crate) fn crc(&self) -> io::Result<u32> {
        use nix::errno::Errno;
        use nix::unistd::{Whence, lseek};

        if self.file.metadata()?.len() != self.len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut crc = crc32fast::Hasher::new();
        let mut buffer = vec![0; 256 * 1024];
        let mut offset = 0;
        while offset < self.len {
            let (start, end) = match lseek(&self.file, offset as i64, Whence::SeekData) {
                Ok(start) if (start as u64) < self.len => {
                    let end = lseek(&self.file, start, Whence::SeekHole)? as u64;
                    (start as u64, end.min(self.len))
                }
                Ok(_) | Err(Errno::ENXIO) => (self.len, self.len),
                Err(Errno::EINVAL | Errno::ENOTSUP) => (offset, self.len),
                Err(issue) => return Err(issue.into()),
            };
            if start < offset || end < start || end == offset {
                return Err(io::ErrorKind::InvalidData.into());
            }
            append_zeros(&mut crc, start - offset);
            offset = start;
            while offset < end {
                let len = (end - offset).min(buffer.len() as u64) as usize;
                self.read_at(offset, &mut buffer[..len])?;
                crc.update(&buffer[..len]);
                offset += len as u64;
            }
        }
        if self.file.metadata()?.len() != self.len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(crc.finalize())
    }
}

// Append a sparse extent in logarithmic time without reading or materializing its zeros.
fn append_zeros(crc: &mut crc32fast::Hasher, mut len: u64) {
    if len == 0 {
        return;
    }
    let mut block = crc32fast::Hasher::new();
    block.update(&[0]);
    loop {
        if len & 1 != 0 {
            crc.combine(&block);
        }
        len >>= 1;
        if len == 0 {
            break;
        }
        block.combine(&block.clone());
    }
}

struct Reservation {
    budget: Arc<ElfBudget>,
    size: usize,
}
impl Reservation {
    fn acquire(budget: &Arc<ElfBudget>, size: usize) -> std::result::Result<Self, ()> {
        let mut used = budget.used.lock().map_err(|_| ())?;
        let total = used
            .0
            .checked_add(size)
            .filter(|&n| n <= CACHE_BYTES)
            .ok_or(())?;
        if used.1 >= CACHE_RANGES {
            return Err(());
        }
        *used = (total, used.1 + 1);
        Ok(Self {
            budget: budget.clone(),
            size,
        })
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|e| e.into_inner());
        used.0 -= self.size;
        used.1 -= 1;
    }
}
struct StoredRange {
    bytes: Box<[u8]>,
    _permit: Reservation,
}
#[derive(Default)]
struct RangeArena(Mutex<HashMap<(u64, u64), StoredRange>>);
impl RangeArena {
    fn load(
        &self,
        file: &File,
        budget: &Arc<ElfBudget>,
        offset: u64,
        len: u64,
    ) -> std::result::Result<&[u8], ()> {
        let key = (offset, len);
        let mut ranges = self.0.lock().map_err(|_| ())?;
        if !ranges.contains_key(&key) {
            drop(ranges);
            let size = usize::try_from(len).map_err(|_| ())?;
            let permit = Reservation::acquire(budget, size)?;
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(size).map_err(|_| ())?;
            bytes.resize(size, 0);
            file.read_exact_at(&mut bytes, offset).map_err(|_| ())?;
            let range = StoredRange {
                bytes: bytes.into_boxed_slice(),
                _permit: permit,
            };
            ranges = self.0.lock().map_err(|_| ())?;
            ranges.entry(key).or_insert(range);
        }
        let bytes = std::ptr::from_ref(ranges.get(&key).ok_or(())?.bytes.as_ref());
        // Entries are never removed or replaced. Rehashing moves the box but
        // leaves its immutable allocation valid for the lifetime of the arena.
        Ok(unsafe { &*bytes })
    }
}

impl<'a> ReadRef<'a> for &'a ElfFile {
    fn len(self) -> std::result::Result<u64, ()> {
        Ok(self.len)
    }

    fn read_bytes_at(self, offset: u64, len: u64) -> std::result::Result<&'a [u8], ()> {
        if offset.checked_add(len).is_none_or(|end| end > self.len) {
            return Err(());
        }
        if len == 0 {
            return Ok(&[]);
        }
        self.ranges.load(&self.file, &self.budget, offset, len)
    }

    fn read_bytes_at_until(
        self,
        range: Range<u64>,
        delimiter: u8,
    ) -> std::result::Result<&'a [u8], ()> {
        if range.start >= range.end || range.end > self.len {
            return Err(());
        }
        let mut offset = range.start;
        while offset < range.end {
            let start = offset - offset % STRING_BLOCK;
            let end = (start + STRING_BLOCK).min(self.len);
            let block = self.read_bytes_at(start, end - start)?;
            let scan_end = end.min(range.end);
            let suffix = &block[(offset - start) as usize..(scan_end - start) as usize];
            if let Some(index) = suffix.iter().position(|&byte| byte == delimiter) {
                return if offset == range.start {
                    Ok(&suffix[..index])
                } else {
                    self.read_bytes_at(range.start, offset - range.start + index as u64)
                };
            }
            offset = scan_end;
        }
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_crc_matches_dense_crc() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let mut dense = vec![0; 4 * 1024 * 1024 + 29];
        for (start, bytes) in [(63, &b"header"[..]), (3_000_017, &b"payload"[..])] {
            dense[start..start + bytes.len()].copy_from_slice(bytes);
            file.as_file().write_all_at(bytes, start as u64)?;
        }
        file.as_file().set_len(dense.len() as u64)?;
        let elf = ElfFile::open(file.path(), Arc::default())?;
        assert_eq!(elf.crc()?, crc32fast::hash(&dense));
        Ok(())
    }
}
