use crate::rpc::ToolReply;
use aidbg_model::{ErrorKind, ModelError, Result, session::*};
use serde::de::DeserializeOwned;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
pub struct Output {
    #[serde(skip)]
    pub control: bool,
    pub value: OutputItem,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum OutputItem {
    Frame(Box<OutputFrame>),
    Raw(Value),
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Fmt,
    StopSummary,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputFrame {
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
}
impl OutputItem {
    pub fn kind(&self) -> Option<Kind> {
        match self {
            Self::Frame(f) => Some(f.kind),
            Self::Raw(_) => None,
        }
    }
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Frame(f) => f.text.as_deref(),
            Self::Raw(v) => v["text"].as_str(),
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionReply {
    pub result: Value,
    pub c_tasks: Value,
    pub output: Vec<Output>,
    pub error: Option<String>,
    pub target_error: Option<String>,
    pub paused_threads: Vec<i32>,
    pub running_scripts: Vec<u64>,
    pub pending_events: u32,
    pub event_queue_full: bool,
    pub dropped_events: u64,
    pub dropped_signals: u64,
    pub output_dropped: bool,

    pub session: Option<SessionState>,
    pub diagnostic: Option<ModelError>,
    pub signals: Vec<SignalReport>,
    pub paused_stops: Vec<PausedStop>,
    pub process_output: Option<ProcessOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfSummary>,
}
fn decode<T: DeserializeOwned + Default>(field: &str, data: &[u8]) -> Result<T> {
    if data.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(data).map_err(|e| {
        ModelError::new(
            ErrorKind::Backend,
            format!("invalid {field} in debugger reply: {e}"),
        )
    })
}
impl SessionReply {
    pub fn decode(r: ToolReply) -> Result<Self> {
        let session = if let Some(s) = &r.session {
            Some(SessionState {
                target: (!s.state.is_empty()).then(|| SessionTarget {
                    pid: s.pid,
                    state: s.state.clone(),
                }),
                events: decode("events", &s.events)?,
                outcomes: s.outcomes.clone().into_iter().collect(),
                more_output: s.has_more_output,
                output_dropped: s.output_dropped,
            })
        } else {
            None
        };
        Ok(Self {
            session,
            result: decode("result", &r.result_json)?,
            c_tasks: decode("c_tasks", &r.c_tasks_json)?,
            output: r
                .session_output
                .into_iter()
                .map(|o| {
                    Ok(Output {
                        control: o.control,
                        value: serde_json::from_slice(&o.json)
                            .map_err(|e| ModelError::new(ErrorKind::Backend, e.to_string()))?,
                    })
                })
                .collect::<Result<_>>()?,
            error: r.error,
            target_error: r.target_error,
            paused_threads: r.paused_threads,
            running_scripts: r.running_scripts,
            pending_events: r.pending_events,
            event_queue_full: r.event_queue_full,
            dropped_events: r.dropped_events,
            dropped_signals: r.dropped_signals,
            output_dropped: r.output_dropped,

            diagnostic: decode("diagnostic", &r.diagnostic)?,
            signals: decode("signals", &r.signals_json)?,
            paused_stops: decode("paused stops", &r.paused_stops_json)?,
            process_output: decode("process output", &r.process_output_json)?,
            elf: decode("ELF summary", &r.elf_summary_json)?,
        })
    }
}
#[test]
fn diagnostics_round_trip() {
    let mut d = ModelError::new(ErrorKind::Ambiguous, "ambiguous");
    d.code = Some("NEW_CODE".into());
    d.candidates.push("libfoo.so".into());
    d.hint = Some("qualify the name".into());
    let mut reply = ToolReply {
        diagnostic: serde_json::to_vec(&d).unwrap(),
        ..Default::default()
    };
    assert_eq!(
        SessionReply::decode(reply.clone()).unwrap().diagnostic,
        Some(d)
    );
    reply.signals_json = vec![0];
    assert!(SessionReply::decode(reply.clone()).is_err());
}
