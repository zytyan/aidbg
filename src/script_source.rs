use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::Path,
};

pub(crate) const MAX_SOURCE_BYTES: usize = 64 * 1024;

pub fn read(path: &Path) -> crate::Result<String> {
    if path.extension().and_then(|ext| ext.to_str()) != Some("ts") {
        return Err(crate::error("expected a .ts file"));
    }
    Ok(String::from_utf8(read_file(
        path,
        MAX_SOURCE_BYTES as u64,
    )?)?)
}

pub(crate) fn read_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not block the debugger or MCP worker.
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    if !path.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(format!("file exceeds {limit} bytes")));
    }
    Ok(bytes)
}
