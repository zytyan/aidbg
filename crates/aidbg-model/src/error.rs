use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorKind {
    NotSupport,
    NoTarget,
    NotFound,
    Ambiguous,
    SourceUnavailable,
    Unavailable,
    InvalidInput,
    Timeout,
    Stale,
    Backend,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelError {
    pub kind: ErrorKind,
    pub code: Option<String>,
    pub message: String,
    pub hint: Option<String>,
    pub candidates: Vec<String>,
}
impl ModelError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            code: None,
            hint: None,
            candidates: vec![],
        }
    }
}
impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ModelError {}
pub type Result<T> = std::result::Result<T, ModelError>;
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Range {
    // Offsets are zero-based UTF-16 code units, with the end exclusive.
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

#[derive(PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CompileDiagnostic {
    pub source: String,
    pub code: String,
    pub severity: String,
    pub message: String,
    pub file: Option<String>,
    pub range: Option<Range>,
}

impl CompileDiagnostic {
    pub fn is_error(&self) -> bool {
        self.severity == "error"
    }
}

impl ModelError {
    pub fn not_support(reason: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotSupport, reason)
    }
    pub fn coded(kind: ErrorKind, code: &str, message: impl Into<String>, hint: Option<&str>) -> Self {
        Self { code: Some(code.into()), hint: hint.map(String::from), ..Self::new(kind, message) }
    }
}

impl crate::session::DiagnosticInfo {
    pub fn new(code: &str, message: impl Into<String>, hint: Option<&str>) -> Self {
        Self { code: code.into(), message: message.into(), hint: hint.map(String::from) }
    }
}
