//! Embedded C frontend and target-independent bytecode. A compilation owns
//! its tree, constants and positions. Only the session may read or call a target.
mod frontend;
mod gdb;
mod module;
mod bytecode;
mod numeric;
mod library;
mod output;
mod compiler;
mod vm;
pub use vm::{Bindings,Execution,External,Memory,Shared,Statistics,Step};
pub use bytecode::{BreakKind,Control,Info,Location,PauseScope,Site,Window};
pub use compiler::Compiler;
pub use module::{Abi,Definitions,Function,Import,Program,Storage};
pub use output::Stream;
use std::{fmt, time::Duration};
pub use frontend::{Types, TypeName, Shape, Scalar, Field, Qualifiers};

pub const SOURCE_LIMIT: usize = 64 * 1024;
pub type Result<T> = std::result::Result<T, Error>;
const PROBE_HELP:&str = r#"Inside main use aidbg_listen(once) { aidbg_breakpoint("work") { aidbg_bt(3); } }. To keep listening use aidbg_listen { aidbg_breakpoint("work") { ... } aidbg_timeout(2s) { break; } }."#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    /// Byte offset in the decoded C source.
    pub position: u32,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, position: u32, message: impl Into<String>) -> Self {
        Self { code, position, message:message.into() }
    }
    fn unsupported(position:u32, message:impl Into<String>)->Self {
        Self::new("C_UNSUPPORTED",position,message)
    }
    fn internal(message:impl Into<String>)->Self {
        Self::new("C_BYTECODE",0,message)
    }
    fn limit(message:impl Into<String>)->Self {
        Self::new("C_LIMIT",0,message)
    }
    pub fn detail(&self, src:&str) -> String {
        let offset = src.floor_char_boundary(self.position as usize);
        // Aro already includes original locations, notes and excerpts.
        if self.code=="C_CHECK" && self.message.starts_with("eval.c:") {
            let first=self.message.lines().next().unwrap_or_default();
            if first.contains("pointer to integer conversion") && self.message.lines().nth(1).is_some_and(|line|line.contains("aidbg_arg")) {
                return format!("{}\naidbg_arg(i) returns void *. For a named integer use target_local sequence; for an integer register use (unsigned)(uintptr_t)aidbg_arg(1).",self.message);
            }
            if ["aidbg_listen","aidbg_timeout","aidbg_breakpoint","aidbg_wait","aidbg_hit","aidbg_return","aidbg_software_breakpoint","aidbg_watchpoint","target_signal","aidbg_catch_syscall"]
                .iter().any(|name|first.contains(&format!("undeclared function '{name}'"))) {
                return format!("{}\n{PROBE_HELP}",self.message);
            }
            if first.contains("expected ';', found '{'") {
                return format!("{}\nFor a C initializer, put '=' before the braces, e.g. 'Pair p = {{1, 2}};'.",self.message);
            }
            if first.contains("expected ';', found '&'") {
                return format!("{}\nFor a C++ reference, use a C pointer 'const Item *p = &items[i];' and 'p->field', or copy 'Item x = items[i];' and read 'x.field'.",self.message);
            }
            if self.message.contains("initializer for aggregate with no elements") {
                return format!("{}\nFor positional initialization, declare the full struct in C first. With a debug type, set the fields you need by name, e.g. `struct Item x; x.id = 1;`",self.message);
            }
            if src[offset..].starts_with("namespace") && self.message.contains("type specifier missing") {
                return format!("{}\nOmit C++ namespace blocks. Use the actual variable name with an existing qualified type, e.g. `extern demo::Node ports[343];`",self.message);
            }
            // In a copied C++ prototype, "const Name *" before a struct
            // declaration otherwise gets only implicit-int and ') expected'.
            if self.message.contains("type specifier missing") || self.message.contains("unknown type name") {
                let name=src[offset..].split(|c:char| !c.is_ascii_alphanumeric() && c!='_').next().unwrap_or("");
                if !name.is_empty() && name.len()<=128 {
                    let words=src.split_whitespace();
                    if words.clone().zip(words.skip(1)).any(|(a,b)|a=="struct" &&
                        b.strip_prefix(name).is_some_and(|suffix|suffix.is_empty() || suffix.starts_with('{'))) {
                        return format!("{}\nPut 'struct {name} {{ ... }};' before the prototype. Then use '{name} *' or 'struct {name} *'.",self.message);
                    }
                }
            }
            return self.message.clone();
        }
        let line = src[..offset].bytes().filter(|c| *c == b'\n').count()+1;
        let col = src[..offset].rsplit('\n').next().unwrap_or("").encode_utf16().count()+1;
        format!("eval.c:{line}:{col}: {}",self.message)
    }
    pub fn diagnostic(&self,src:&str)->String {
        format!("{} at {}",self.code,self.detail(src))
    }
}

impl fmt::Display for Error {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {
        write!(f,"{}: {}",self.code,self.message)
    }
}
impl std::error::Error for Error {}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Arch { X86_64, Aarch64 }
#[derive(Clone,Copy,Debug,Default)]
pub struct Timings {
    pub parse:Duration, pub lower:Duration, pub optimize:Duration, pub emit:Duration,
    /// Included in parse time. Never incremented by an executing program.
    pub types:Duration, pub queries:u32, pub names:u32, pub fields:u32, pub alignments:u32,
}
