mod compiler;
mod core;
mod frame;
pub mod session;

use serde::Serialize;
use std::path::PathBuf;

pub(super) struct CoreSymbols {
    executable: Option<PathBuf>,
    debug_symbols: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Range {
    // Offsets are zero-based UTF-16 code units, with the end exclusive.
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

#[derive(PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub source: &'static str,
    pub code: String,
    pub severity: &'static str,
    pub message: String,
    pub file: Option<String>,
    pub range: Option<Range>,
}

impl Diagnostic {
    fn is_error(&self) -> bool {
        self.severity == "error"
    }
}
