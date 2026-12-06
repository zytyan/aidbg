pub mod core;
pub mod frame;
pub mod session;

pub use aidbg_model::{CompileDiagnostic as Diagnostic, Range};
use std::path::PathBuf;

pub struct CoreSymbols {
    pub executable: Option<PathBuf>,
    pub debug_symbols: Option<PathBuf>,
}
