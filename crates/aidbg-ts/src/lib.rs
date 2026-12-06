pub use aidbg_model::{CompileDiagnostic as Diagnostic, Range};
pub mod compiler;
pub mod source_map;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
    std::io::Error::other(message.into()).into()
}
