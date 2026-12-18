use crate::VAddr;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StopEvent {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "event_number")]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakpoint_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<VAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault_address: Option<VAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_number: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<VAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<VAddr>,
    // Only used by native stop summaries. Scripts count the hits they select.
    #[serde(skip)]
    pub hit_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "event_number")]
    pub number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "event_number")]
    pub catch_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_names: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "parameter_slots")]
    pub parameters: Option<[Option<Parameter>; 6]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<[VAddr; 6]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pathname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignalReport {
    pub kind: String,
    pub sequence: u64,
    pub tid: i32,
    pub paused: bool,
    pub reason: String,
    pub signal_number: i32,
    pub signal_name: String,
    pub fault_address: Option<VAddr>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PausedStop {
    pub tid: i32,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal_name: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitingEvent {
    pub id: u64,
    pub kind: String,
    pub tid: Option<i32>,
    pub script_id: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionTarget {
    pub pid: Option<i32>,
    pub state: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
#[serde(default)]
pub struct SessionState {
    pub target: Option<SessionTarget>,
    pub events: Vec<StopEvent>,
    pub input_scripts: BTreeMap<String, u64>,
    pub outcomes: BTreeMap<u64, String>,
    pub output_dropped: bool,
    pub more_output: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProcessOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub chunks: Vec<(String, String)>,
    pub truncated: bool,
    pub more: bool,
    pub more_bytes: u64,
    pub dropped_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "exitCode")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "exitSignal")]
    pub exit_signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub released: Option<Vec<ProcessOutput>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticInfo {
    pub code: String,
    pub message: String,
    #[serde(serialize_with = "crate::nullable")]
    pub hint: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_diagnostics: Option<Vec<DiagnosticInfo>>,
    pub view: String,
    pub elf_type: String,
    pub source: String,
    pub architecture: Option<String>,
    pub machine: String,
    pub class: u32,
    pub endianness: String,
    pub entry: VAddr,
    pub flags: VAddr,
    pub build_id: Option<String>,
    pub logical_size: VAddr,
    pub program_table: String,
    pub program_headers: Option<u64>,
    pub load_segments: Option<u64>,
    pub note_segments: Option<u64>,
    pub section_table: String,
    pub section_headers: Option<u64>,
    pub sections: Option<u64>,
    pub note_records: u64,
    pub note_scan: String,
    pub thread_registers: String,
    pub threads: Option<u64>,
    pub symtab_section: Option<bool>,
    pub dynsym_section: Option<bool>,
    pub dwarf_section: Option<bool>,
    pub btf_section: Option<bool>,
    pub diagnostics: Vec<DiagnosticInfo>,
}

fn event_number<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::Error;
    v.map(|n| {
        crate::JsInt::try_from(i64::try_from(n).map_err(S::Error::custom)?)
            .map_err(S::Error::custom)
    })
    .transpose()?
    .serialize(s)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parameter {
    #[serde(serialize_with = "crate::nullable")]
    pub name: Option<String>,
    #[serde(serialize_with = "crate::nullable")]
    pub r#type: Option<String>,
}

fn parameter_slots<S: serde::Serializer>(
    slots: &Option<[Option<Parameter>; 6]>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    #[derive(serde::Serialize)]
    #[serde(transparent)]
    struct Slot<'a>(#[serde(serialize_with = "crate::nullable")] Option<&'a Parameter>);
    match slots {
        Some(slots) => s.collect_seq(slots.iter().map(|p| Slot(p.as_ref()))),
        None => s.serialize_none(),
    }
}
