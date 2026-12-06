#[derive(Default, Copy, Clone, Debug, PartialEq, Eq)]
pub enum CoreMode {
    #[default]
    CoreStack = 0,
    CoreLite = 1,
    CoreStack4k = 2,
    CoreStandard = 3,
    CoreExtended = 4,
    CoreFull = 5,
}
impl TryFrom<i32> for CoreMode {
    type Error = crate::ModelError;
    fn try_from(n: i32) -> crate::Result<Self> {
        match n {
            0 => Ok(Self::CoreStack),
            1 => Ok(Self::CoreLite),
            2 => Ok(Self::CoreStack4k),
            3 => Ok(Self::CoreStandard),
            4 => Ok(Self::CoreExtended),
            5 => Ok(Self::CoreFull),
            _ => Err(crate::ModelError::new(
                crate::ErrorKind::InvalidInput,
                "invalid CoreMode",
            )),
        }
    }
}
#[derive(Default, Copy, Clone, Debug, PartialEq, Eq)]
pub enum SymbolMatch {
    #[default]
    Exact = 0,
    Glob = 1,
    Regex = 2,
    CppSignature = 3,
    CppName = 4,
    RegexText = 5,
    RegexData = 6,
}
impl TryFrom<i32> for SymbolMatch {
    type Error = crate::ModelError;
    fn try_from(n: i32) -> crate::Result<Self> {
        match n {
            0 => Ok(Self::Exact),
            1 => Ok(Self::Glob),
            2 => Ok(Self::Regex),
            3 => Ok(Self::CppSignature),
            4 => Ok(Self::CppName),
            5 => Ok(Self::RegexText),
            6 => Ok(Self::RegexData),
            _ => Err(crate::ModelError::new(
                crate::ErrorKind::InvalidInput,
                "invalid SymbolMatch",
            )),
        }
    }
}
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct SearchSymbolsRequest {
    pub pid: i32,
    pub pattern: String,
    pub match_mode: i32,
    pub module: Option<String>,
    pub limit: Option<u32>,
    pub target_id: Option<String>,
    pub run_id: Option<String>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct DisassembleRequest {
    pub pid: i32,
    pub address: u64,
    pub before: Option<u32>,
    pub after: Option<u32>,
    pub start: Option<u64>,
    pub target_id: Option<String>,
    pub run_id: Option<String>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct SearchMemoryRequest {
    pub target_id: String,
    pub pattern: Vec<u8>,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub limit: Option<u32>,
    pub max_scan_bytes: Option<u32>,
    pub alignment: Option<u32>,
    pub pointer_value: Option<u64>,
    pub instruction_references: bool,
    pub pid: Option<i32>,
    pub run_id: Option<String>,
    pub resume_from: Option<u64>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct InspectRequest {
    pub pid: i32,
    pub tid: Option<i32>,
    pub expression: String,
    pub module: Option<String>,
    pub instance: Option<u64>,
    pub run_id: Option<String>,
    pub timeout_ms: Option<u32>,
    pub expand: Option<InspectExpansion>,
    pub target_id: Option<String>,
    pub frame_index: Option<u32>,
    pub expressions: Vec<String>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Copy)]
pub struct InspectExpansion {
    pub offset: u32,
    pub limit: Option<u32>,
}
impl CoreMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::CoreLite => "lite",
            Self::CoreStack4k => "stack-4k",
            Self::CoreStack => "stack",
            Self::CoreStandard => "standard",
            Self::CoreExtended => "extended",
            Self::CoreFull => "full",
        }
    }

    pub fn includes_data(self) -> bool {
        matches!(self, Self::CoreStandard | Self::CoreExtended)
    }

    pub fn needs_elf_memory(self) -> bool {
        !matches!(self, Self::CoreLite | Self::CoreFull)
    }
}
