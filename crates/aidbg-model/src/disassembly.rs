use std::sync::Arc;
pub const MAX_INSTRUCTIONS: usize = 1024;
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
    pub byte_source: &'static str,
    pub references: Vec<InstructionRef>,
}

pub struct InstructionRef {
    pub address: u64,
    pub kind: &'static str,
    pub import: Option<ImportReference>,
}

pub struct ImportReference {
    pub slot: u64,
    pub requested: String,
    pub plt: bool,
    pub binding: Option<Arc<ImportBinding>>,
}

pub struct ImportBinding {
    pub address: u64,
    pub name: String,
    pub module: String,
    pub offset: u64,
}

pub struct DisasWindow {
    pub instructions: Vec<Instruction>,
    pub next_addr: u64,
    pub end: Option<u64>,
    pub whole: bool,
}
impl crate::Addressable for Instruction {
    fn vaddr(&self) -> crate::VAddr {
        crate::VAddr(self.address)
    }
}
