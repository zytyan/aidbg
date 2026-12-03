#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_os = "windows", target_arch = "x86_64")
)))]
compile_error!("aidbg supports Linux x86_64/AArch64 and the Windows x64 client");

#[cfg(target_os = "linux")]
pub mod breakpoint;
#[cfg(target_os = "linux")]
pub mod code;
#[cfg(target_os = "linux")]
pub mod coredump;
#[cfg(target_os = "windows")]
#[path = "coredump/config.rs"]
pub mod coredump;
#[cfg(target_os = "linux")]
mod cpp_names;
#[cfg(target_os = "linux")]
pub mod disassembly;
#[cfg(target_os = "linux")]
mod elf_file;
#[cfg(target_os = "linux")]
mod elf_inspect;
#[cfg(target_os = "linux")]
mod launch;
#[cfg(target_os = "linux")]
mod modules;
#[cfg(target_os = "linux")]
pub mod perf;
#[cfg(target_os = "linux")]
mod process_io;
#[cfg(target_os = "linux")]
mod procfs;
#[cfg(target_os = "linux")]
mod regs;
pub mod presentation;
pub mod rpc;
#[cfg(target_os = "linux")]
pub mod script;
pub mod script_source;
pub mod script_types;
#[cfg(target_os = "linux")]
mod snapshot_timing;
#[cfg(target_os = "linux")]
mod software_breakpoint;
#[cfg(target_os = "linux")]
pub mod symbols;
#[cfg(target_os = "linux")]
mod trace;
#[cfg(target_os = "linux")]
mod unwind;
#[cfg(target_os = "linux")]
mod wait;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_REVISION: Option<&str> = option_env!("AIDBG_BUILD_REVISION");

pub const BUILD_VERSION: &str = env!("AIDBG_BUILD_VERSION");

#[derive(Clone, serde::Serialize)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<&'static str>,
}

impl Diagnostic {
    pub fn new(code: &'static str, message: impl Into<String>, hint: Option<&'static str>) -> Self {
        Self {
            code,
            message: message.into(),
            hint,
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(f)
    }
}

impl std::fmt::Debug for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Diagnostic")
            .field("code", &self.code)
            .field("message", &self.message)
            .finish()
    }
}

impl std::error::Error for Diagnostic {}

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    std::io::Error::other(message.into()).into()
}

pub fn hex(v: u64) -> String {
    format!("0x{v:x}")
}
#[cfg(target_os = "linux")]
use std::{fs::File, io::Read, path::Path};

#[cfg(target_os = "linux")]
fn machine(root: &Path) -> Result<&'static str> {
    let mut h = [0u8; 20];
    File::open(root.join("exe"))?.read_exact(&mut h)?;
    if h[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
        return Err(error("expected a little-endian ELF64 tracee"));
    }
    match u16::from_le_bytes([h[18], h[19]]) {
        62 => Ok("x86_64"),
        183 => Ok("aarch64"),
        n => Err(error(format!("unsupported ELF machine {n}"))),
    }
}
