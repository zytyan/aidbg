use crate::rpc::ToolReply;
use aidbg_model::{ErrorKind, ModelError, Result, session::*};
use serde::de::DeserializeOwned;

pub struct SessionReply {
    pub session: Option<SessionState>,
    pub diagnostic: Option<ModelError>,
    pub waiting_events: Vec<WaitingEvent>,
    pub signals: Vec<SignalReport>,
    pub paused_stops: Vec<PausedStop>,
    pub process_output: Option<ProcessOutput>,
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
    pub fn decode(r: &ToolReply) -> Result<Self> {
        let session = if let Some(s) = &r.session {
            Some(SessionState {
                target: (!s.state.is_empty()).then(|| SessionTarget {
                    pid: s.pid,
                    state: s.state.clone(),
                }),
                events: decode("events", &s.events)?,
                input_scripts: s.input_scripts.clone().into_iter().collect(),
                outcomes: s.outcomes.clone().into_iter().collect(),
                more_output: s.has_more_output,
                output_dropped: s.output_dropped,
            })
        } else {
            None
        };
        Ok(Self {
            session,
            diagnostic: decode("diagnostic", &r.diagnostic)?,
            waiting_events: decode("waiting events", &r.waiting_events_json)?,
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
    assert_eq!(SessionReply::decode(&reply).unwrap().diagnostic, Some(d));
    reply.signals_json = vec![0];
    assert!(SessionReply::decode(&reply).is_err());
}
