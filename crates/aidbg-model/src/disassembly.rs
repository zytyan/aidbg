use std::sync::Arc;
pub const MAX_INSTRUCTIONS: usize = 1024;
pub struct Instruction {
    pub address: crate::VAddr,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub byte_source: &'static str,
    pub references: Vec<InstructionRef>,
}

pub struct InstructionRef {
    pub address: crate::VAddr,
    pub kind: &'static str,
    pub import: Option<ImportReference>,
}

pub struct ImportReference {
    pub slot: crate::VAddr,
    pub requested: String,
    pub plt: bool,
    pub binding: Option<Arc<ImportBinding>>,
}

pub struct ImportBinding {
    pub address: crate::VAddr,
    pub name: String,
    pub module: String,
    pub offset: u64,
}

pub struct DisasWindow {
    pub instructions: Vec<Instruction>,
    pub next_addr: crate::VAddr,
    pub end: Option<crate::VAddr>,
    pub whole: bool,
}
impl crate::Addressable for Instruction {
    fn vaddr(&self) -> crate::VAddr {
        self.address
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Script,
    Gdb,
    Bytes,
    Mixed,
    Examine,
}

pub struct Label {
    pub name: String,
    pub offset: u64,
    pub module: bool,
    /// Exclusive end of a containing text symbol of known size.
    pub code_end: Option<crate::VAddr>,
}

pub struct DisasRequest {
    pub start: crate::VAddr,
    pub end: Option<crate::VAddr>,
    pub count: Option<u32>,
    pub mode: Mode,
}
