//! Test-only pipeline for the Port array scan and live calls.
mod frontend;
mod bytecode;
mod compiler;
mod vm;
mod fixture;
pub use fixture::Fixture;

pub use bytecode::{Program,Callee,Linkage,Object};
pub use compiler::Compiler;
pub use frontend::Types;
pub use vm::{Counts,Target,Execution,Step,Shared};
pub type Result<T> = std::result::Result<T,Box<dyn std::error::Error+Send+Sync>>;
