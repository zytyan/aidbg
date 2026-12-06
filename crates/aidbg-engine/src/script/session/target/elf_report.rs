use aidbg_model::session::DiagnosticInfo;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ElfReport {
    Summary(Box<Summary>),
    Page(Box<Page>),
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Item {
    Segment(Segment),
    Section(Section),
    Note(Note),
    Address(Address),
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct InstanceInfo {
    pub base: String,
    pub load_bias: String,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]

pub struct Summary {
    pub view: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_diagnostics: Option<Vec<DiagnosticInfo>>,
    pub elf_type: String,
    pub source: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub architecture: Option<String>,
    pub machine: String,
    pub class: u32,
    pub endianness: String,
    pub entry: String,
    pub flags: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub build_id: Option<String>,
    pub logical_size: String,
    pub program_table: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub program_headers: Option<u32>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub load_segments: Option<u32>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub note_segments: Option<u32>,
    pub section_table: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub section_headers: Option<u32>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub sections: Option<u32>,
    pub note_records: u32,
    pub note_scan: String,
    pub thread_registers: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub threads: Option<u32>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub symtab_section: Option<bool>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub dynsym_section: Option<bool>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub dwarf_section: Option<bool>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub btf_section: Option<bool>,
    pub diagnostics: Vec<DiagnosticInfo>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Page {
    pub view: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<InstanceInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_diagnostics: Option<Vec<DiagnosticInfo>>,
    pub items: Vec<Item>,
    pub offset: u32,
    pub total: u32,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub next_offset: Option<u32>,
    pub diagnostics: Option<Vec<DiagnosticInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_scan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_address: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Segment {
    pub index: u32,
    pub r#type: String,
    pub type_id: u32,
    pub permissions: String,
    pub flags: String,
    pub virtual_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_address: Option<String>,
    pub file_offset: String,
    pub file_size: String,
    pub memory_size: String,
    pub alignment: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Section {
    pub index: u32,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub name: Option<String>,
    pub r#type: String,
    pub type_id: u32,
    pub flags: String,
    pub virtual_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_address: Option<String>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub file_offset: Option<String>,
    pub file_state: String,
    pub size: String,
    pub alignment: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Note {
    pub index: u32,
    pub file_offset: String,
    pub owner: String,
    pub owner_truncated: bool,
    pub r#type: String,
    pub type_id: u32,
    pub description_size: String,
    pub decode_state: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Address {
    pub segment_index: u32,
    pub segment: Segment,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub file_offset: Option<String>,
    pub state: String,
}

impl From<&crate::Diagnostic> for DiagnosticInfo {
    fn from(d: &crate::Diagnostic) -> Self {
        Self {
            code: d.code.into(),
            message: d.message.clone(),
            hint: d.hint.map(Into::into),
        }
    }
}
impl ElfReport {
    pub fn set_path(&mut self, path: Option<String>) {
        match self {
            Self::Summary(s) => s.path = path,
            Self::Page(p) => p.path = path,
        }
    }
}
