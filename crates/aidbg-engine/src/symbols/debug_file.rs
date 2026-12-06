use super::*;
pub(crate) fn path_matches(module: &Module, filter: &str) -> bool {
    matches_module_path(&module.path(), filter)
}

pub(crate) fn matches_module_path(path: &Path, filter: &str) -> bool {
    path == Path::new(filter) || path.file_name() == Some(OsStr::new(filter))
}

pub(super) fn module_matches(module: &Module, filter: &str, build_id: Option<&[u8]>) -> bool {
    path_matches(module, filter)
        || build_id.is_some_and(|id| id_hex(id).eq_ignore_ascii_case(filter))
}

pub(crate) fn may_be_build_id(filter: &str) -> bool {
    filter.len() >= 2
        && filter.len().is_multiple_of(2)
        && filter.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn debug_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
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
