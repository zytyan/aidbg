//! Verified ELF inputs for live queries. Load instances and DWARF indexes
//! have separate lifetimes from the files they refer to.
use super::{DebugFile, IMAGE_LIMIT};
use crate::{Result, error, modules::Module};
use std::{
    fs::{self, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const CACHE_BYTES: usize = 128 * 1024 * 1024;
const CACHE_ENTRIES: usize = 32;
const DEBUG_RETRY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp(u64, u64, u64, i64, i64, i64, i64);

impl From<&Metadata> for Stamp {
    fn from(info: &Metadata) -> Self {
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

#[derive(Clone, PartialEq, Eq)]
struct DebugKey {
    stamp: Stamp,
    mount: (u64, u64),
    root: (u64, u64),
    path: PathBuf,
}

pub(super) struct Cache<K, V>(Vec<(K, V, usize)>);

impl<K: PartialEq, V: Clone> Cache<K, V> {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) fn retain(&mut self, valid: impl Fn(&K) -> bool) {
        self.0.retain(|r| valid(&r.0));
    }
    pub(super) fn get(&mut self, key: &K, valid: impl FnOnce(&V) -> bool) -> Option<V> {
        let index = self.0.iter().position(|entry| &entry.0 == key)?;
        let entry = self.0.remove(index);
        if !valid(&entry.1) {
            return None;
        }
        let value = entry.1.clone();
        self.0.push(entry);
        Some(value)
    }

    pub(super) fn insert(&mut self, key: K, value: V, bytes: usize) {
        if bytes > CACHE_BYTES {
            return;
        }
        let mut used: usize = self.0.iter().map(|entry| entry.2).sum();
        while used + bytes > CACHE_BYTES || self.0.len() >= CACHE_ENTRIES {
            used -= self.0.remove(0).2;
        }
        self.0.push((key, value, bytes));
    }
}

pub(super) struct Image {
    pub bytes: Arc<Vec<u8>>,
    pub symbols: super::index::Identity,
    stamp: Stamp,
}

impl Image {
    pub fn open(root: &Path, module: &Module, exe: Option<&Metadata>) -> Result<Self> {
        type Contents = (Arc<Vec<u8>>, super::index::Identity);
        static CACHE: Mutex<Cache<Stamp, Contents>> = Mutex::new(Cache::new());
        // Revalidate access through the target's backing file before serving a hit.
        let mut file = module.open(root, exe.is_some_and(|exe| module.matches(exe)))?;
        let stamp = Stamp::from(&file.metadata()?);
        if stamp.2 > IMAGE_LIMIT {
            return Err(error("module exceeds image byte budget"));
        }
        if let Some((bytes, symbols)) = CACHE
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&stamp, |_| true)
        {
            crate::snapshot_timing::count("image_hit");
            return Ok(Self {
                bytes,
                symbols,
                stamp,
            });
        }
        crate::snapshot_timing::count("image_miss");
        let mut bytes = Vec::new();
        (&mut file).take(IMAGE_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > IMAGE_LIMIT || Stamp::from(&file.metadata()?) != stamp {
            return Err(error("module changed during image read"));
        }
        let mut cache = CACHE.lock().unwrap_or_else(|err| err.into_inner());
        let (bytes, symbols) = cache.get(&stamp, |_| true).unwrap_or_else(|| {
            let size = bytes.len();
            let contents = (Arc::new(bytes), super::index::Identity::default());
            cache.insert(stamp, contents.clone(), size);
            contents
        });
        Ok(Self {
            bytes,
            symbols,
            stamp,
        })
    }

    pub fn parse(&self) -> object::Result<object::File<'_>> {
        object::File::parse(self.bytes.as_slice())
    }

    pub fn imports(&self, image: &object::File<'_>) -> Arc<super::ElfImports> {
        static CACHE: Mutex<Cache<Stamp, Arc<super::ElfImports>>> = Mutex::new(Cache::new());
        if let Some(imports) = CACHE
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&self.stamp, |_| true)
        {
            return imports;
        }
        let imports = Arc::new(super::elf_imports(image, &self.bytes));
        let size = imports
            .slots
            .values()
            .map(|name| name.len() + 64)
            .sum::<usize>()
            + imports.plt.len() * std::mem::size_of::<(u64, u64)>();
        let mut cache = CACHE.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(existing) = cache.get(&self.stamp, |_| true) {
            return existing;
        }
        cache.insert(self.stamp, Arc::clone(&imports), size);
        imports
    }

    pub fn debug(
        &self,
        root: &Path,
        module: &Module,
        object: &object::File<'_>,
    ) -> Option<Arc<DebugFile>> {
        type DebugEntry = (Instant, Option<Arc<DebugFile>>);
        static CACHE: Mutex<Cache<DebugKey, DebugEntry>> = Mutex::new(Cache::new());
        fn identity(path: &Path) -> Option<(u64, u64)> {
            let stat = fs::metadata(path).ok()?;
            Some((stat.dev(), stat.ino()))
        }
        let discover = || {
            crate::snapshot_timing::measure("external_debug", || {
                DebugFile::discover(root, module, object).map(Arc::new)
            })
        };
        let (Some(mount), Some(target_root)) =
            (identity(&root.join("ns/mnt")), identity(&root.join("root")))
        else {
            return discover();
        };
        let key = DebugKey {
            stamp: self.stamp,
            mount,
            root: target_root,
            path: module.path(),
        };
        let valid = |entry: &DebugEntry| entry.0.elapsed() < DEBUG_RETRY;
        if let Some((_, debug)) = CACHE
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key, valid)
        {
            return debug;
        }
        let debug = discover();
        let mut cache = CACHE.lock().unwrap_or_else(|err| err.into_inner());
        if let Some((_, existing)) = cache.get(&key, valid) {
            return existing;
        }
        let bytes = debug.as_ref().map_or(0, |file| file.bytes.len());
        cache.insert(key, (Instant::now(), debug.clone()), bytes);
        debug
    }
}
