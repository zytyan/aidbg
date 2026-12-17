//! Verified ELF inputs for live queries. Load instances and DWARF indexes
//! have separate lifetimes from the files they refer to.
use super::{DebugFile, IMAGE_LIMIT};
use crate::{Result, error, modules::Module};
use std::{
    fs::{self, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, Weak},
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

// Coalesce overlapping cold loads, without serializing unrelated files or
// holding the cache lock across I/O. A slow loader cannot block another
// session indefinitely. On timeout, both readers can still publish safely.
#[derive(Default)]
struct Flight {
    done: Mutex<bool>,
    ready: Condvar,
}

pub(super) struct Loader(Arc<Flight>);

impl Drop for Loader {
    fn drop(&mut self) {
        *self.0.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.0.ready.notify_all();
    }
}

pub(super) struct Loads<K>(Mutex<Vec<(K, Weak<Flight>)>>);

impl<K: Eq> Loads<K> {
    pub const fn new() -> Self { Self(Mutex::new(Vec::new())) }

    pub fn join(&self, key: K) -> Option<Loader> {
        let existing = {
            let mut active = self.0.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|(_, f)| f.strong_count() != 0);
            let Some(flight) = active.iter().find(|(k, _)| *k == key).and_then(|(_, f)| f.upgrade()) else {
                let flight = Arc::new(Flight::default());
                active.push((key, Arc::downgrade(&flight)));
                return Some(Loader(flight));
            };
            flight
        };
        let _phase = crate::snapshot_timing::phase("image_join");
        let done = existing.done.lock().unwrap_or_else(|e| e.into_inner());
        let (done, _) = existing.ready.wait_timeout_while(done, Duration::from_millis(3), |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        crate::snapshot_timing::count(if *done { "image_joined" } else { "image_join_timeout" });
        None
    }
}

pub(super) struct Image {
    pub bytes: Arc<Vec<u8>>,
    pub symbols: super::index::Identity,
    stamp: Stamp,
}

impl Image {
    pub fn open(root: &Path, module: &Module, exe: Option<&Metadata>) -> Result<Self> {
        Self::open_limited(root, module, exe, IMAGE_LIMIT)
    }

    pub(super) fn open_limited(root: &Path, module: &Module, exe: Option<&Metadata>, limit: u64) -> Result<Self> {
        let limit = limit.min(IMAGE_LIMIT);
        type Contents = (Arc<Vec<u8>>, super::index::Identity);
        static CACHE: Mutex<Cache<Stamp, Contents>> = Mutex::new(Cache::new());
        // Revalidate access through the target's backing file before serving a hit.
        let mut file = module.open(root, exe.is_some_and(|exe| module.matches(exe)))?;
        let stamp = Stamp::from(&file.metadata()?);
        if stamp.2 > limit {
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
        static LOADS: Loads<Stamp> = Loads::new();
        let _loader = LOADS.join(stamp);
        // The first check and registration are deliberately outside each
        // other's locks. Recheck even if the previous loader already exited.
        let loaded = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&stamp, |_| true);
        if let Some((bytes, symbols)) = loaded {
            if Stamp::from(&file.metadata()?) != stamp {
                return Err(error("module changed during image read"));
            }
            crate::snapshot_timing::count("image_hit");
            return Ok(Self { bytes, symbols, stamp });
        }
        crate::snapshot_timing::count("image_miss");
        let mut bytes = Vec::with_capacity(stamp.2 as usize + 1);
        (&mut file).take(stamp.2 + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != stamp.2 || Stamp::from(&file.metadata()?) != stamp {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_cold_loads_share_only_matching_files() {
        let loads = Loads::new();
        let first = loads.join(1).unwrap();
        let second = loads.join(2).unwrap();
        // A stalled read has a bounded wait. The joiner can fall back to
        // reading, but must not retire the original loader.
        assert!(loads.join(1).is_none());
        assert!(!*first.0.done.lock().unwrap());
        let observer = first.0.clone();
        drop(first);
        assert!(*observer.done.lock().unwrap());
        assert!(!*second.0.done.lock().unwrap());
        drop(observer);
        assert!(loads.join(1).is_some());
    }
}
