use super::{Message, State, Wake, target::TypeSource};
use crate::{
    Result, error,
    rpc::{self, script_client::Body as Client, script_server::Body as Server},
    script::Diagnostic,
    snapshot_timing::{self, Report},
};
use std::sync::{Arc, mpsc};
use tokio::sync::oneshot;

type Compilation = (Vec<Diagnostic>, Option<(String, String, String)>);

pub(super) struct Submission {
    pub id: u64,
    pub src: String,
    pub globals: String,
    pub generation: u64,
    pub lookup_generation: u64,
    pub timing: Option<Report>,
}

pub(super) struct Checked {
    pub script: Submission,
    pub compiled: Result<Compilation>,
}

pub type Exchange = Box<dyn FnMut(Server) -> Result<Client> + Send>;

fn compile(
    script: &Submission,
    types: Option<TypeSource>,
    remote: bool,
    mut exchange: Exchange,
) -> Result<Compilation> {
    let mut next = Server::Context(rpc::CompileContext {
        id: script.id,
        globals: script.globals.clone(),
        source: remote.then(|| script.src.clone()),
    });
    let mut remaining = 1024;
    loop {
        match exchange(next)? {
            Client::Lookup(batch) => {
                if batch.items.is_empty() || batch.items.len() > remaining {
                    return Err(error("invalid type query count"));
                }
                remaining -= batch.items.len();
                let mut items = Vec::new();
                let mut size = 0;
                for q in batch.items {
                    if q.name.len() > 65536 || q.prefix.len() > 128 {
                        return Err(error("type query too large"));
                    }
                    let graph = types.as_ref().ok_or_else(super::no_target).and_then(|t| {
                        if q.btf {
                            t.resolve_btf_type(&q.name)
                        } else {
                            snapshot_timing::measure("dwarf_query", || {
                                t.resolve_dwarf_type(&q.name)
                            })
                        }
                    });
                    let answer = match graph {
                        Ok(g) => {
                            let (ty, definitions) = g.typescript(&q.prefix);
                            rpc::TypeAnswer {
                                ty,
                                definitions,
                                error: None,
                            }
                        }
                        Err(e) => rpc::TypeAnswer {
                            error: Some(e.to_string()),
                            ..Default::default()
                        },
                    };
                    size += answer.ty.len()
                        + answer.definitions.len()
                        + answer.error.as_ref().map_or(0, String::len);
                    if size > 3 * 1024 * 1024 {
                        return Err(error("type answers too large"));
                    }
                    items.push(answer);
                }
                next = Server::Types(rpc::TypeAnswers { items });
            }
            Client::Compiled(c) => {
                let diagnostics: Vec<Diagnostic> = serde_json::from_slice(&c.diagnostics)?;
                if diagnostics.iter().any(Diagnostic::is_error) == c.module.is_some() {
                    return Err(error("inconsistent compiler result"));
                }
                if let Some(m) = &c.module
                    && (m.js.len() > 1024 * 1024
                        || m.map.len() > 1024 * 1024
                        || m.declarations.len() > 1024 * 1024)
                {
                    return Err(error("compiled module too large"));
                }
                return Ok((diagnostics, c.module.map(|m| (m.js, m.declarations, m.map))));
            }
            Client::Failure(e) => return Err(error(e)),
            _ => return Err(error("unexpected compiler message")),
        }
    }
}

struct Job {
    remote: bool,
    exchange: Exchange,
    script: Submission,
    types: Option<TypeSource>,
    send: oneshot::Sender<Checked>,
}

pub(super) struct Checker(mpsc::Sender<Job>);

// Wake the session even if the compiler unwinds and closes the reply channel.
struct NotifyOnExit(Arc<Wake>);

impl Drop for NotifyOnExit {
    fn drop(&mut self) {
        self.0.notify();
    }
}

impl Checker {
    pub fn new(wake: Arc<Wake>) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("aidbg-check".into())
            .spawn(move || {
                let _exit = NotifyOnExit(wake.clone());
                let jobs = rx;
                for Job {
                    mut script,
                    remote,
                    exchange,
                    types,
                    send,
                } in jobs
                {
                    if let Some(t) = &mut script.timing {
                        t.resume();
                    }
                    let compiled = snapshot_timing::measure("script_check", || {
                        compile(&script, types, remote, exchange)
                    });
                    if let Some(t) = &mut script.timing {
                        t.park();
                    }
                    let _ = send.send(Checked { script, compiled });
                    wake.notify();
                }
            })?;
        Ok(Self(tx))
    }

    pub fn submit(
        &self,
        mut script: Submission,
        state: &State,
        remote: bool,
        exchange: Exchange,
    ) -> Result<oneshot::Receiver<Checked>> {
        let (send, rx) = oneshot::channel();
        let types = state.target.as_ref().map(|target| target.type_source());
        if let Some(t) = &mut script.timing {
            t.park();
        }
        self.0
            .send(Job {
                remote,
                exchange,
                script,
                types,
                send,
            })
            .map_err(|_| error("script checker exited"))?;
        Ok(rx)
    }
}

pub(super) struct Checking {
    pub message: Message,
    pub result: oneshot::Receiver<Checked>,
}

impl Checking {
    pub fn poll(&mut self) -> Option<Result<Checked>> {
        match self.result.try_recv() {
            Ok(checked) => Some(Ok(checked)),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(error("script checker exited"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Command, Worker};
    use crate::{Result, rpc::RunScriptRequest};

    #[tokio::test]
    async fn reject_combined_launch_before_compiling() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "rejected-launch".into())?;
        let reply = worker.request(Command::Script(
            RunScriptRequest {
                source: Some(crate::rpc::run_script_request::Source::Src("console.log(42)".into())),
                rejected_launch: Some(Vec::new()),
                ..Default::default()
            },
            None,
        ))?.receive().await?;
        assert!(reply.error.as_deref().is_some_and(|s| s.contains("run({path}) separately")), "{reply:?}");
        worker.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn input_and_pending_js_progress_during_type_check() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "check-test".into())?;
        let script = |src: String, gate: Option<std::sync::mpsc::Receiver<()>>| {
            let js = src.clone();
            worker.request(Command::Script(
                RunScriptRequest {
                    source: Some(crate::rpc::run_script_request::Source::Src(src)),
                    result_wait_ms: 5000,
                    ..Default::default()
                },
                Some(Box::new(move |_| {
                    if let Some(gate) = &gate {
                        gate.recv_timeout(std::time::Duration::from_secs(5))?;
                    }
                    Ok(super::Client::Compiled(crate::rpc::Compilation {
                        diagnostics: b"[]".to_vec(),
                        module: Some(crate::rpc::ScriptModule {
                            js: js.clone(),
                            declarations: if js.contains("export") {
                                "export declare const answered: boolean;".into()
                            } else {
                                String::new()
                            },
                            map: r#"{"mappings":""}"#.into(),
                        }),
                    }))
                })),
            ))
        };
        let prompt = script(
            "await dbg.ask({},10000); export const answered = true;".into(),
            None,
        )?
        .receive()
        .await?;
        assert_eq!(prompt.waiting_inputs.len(), 1, "{prompt:?}");
        let handler = prompt.waiting_inputs[0].handler.clone();
        let (resume, gate) = std::sync::mpsc::channel();
        let check = script("console.log(1);".into(), Some(gate))?;
        let answer = worker.request(Command::Input(handler, Ok("yes".into())))?;
        assert!(answer.receive().await?.error.is_none());
        // Publishing the first module required pumping QJS before the second
        // check committed. The stale declaration snapshot must be rejected.
        resume.send(())?;
        let reply = check.receive().await?;
        assert!(
            reply
                .error
                .as_deref()
                .is_some_and(|s| s.contains("exports changed")),
            "{reply:?}"
        );
        let retry = script("console.log($.answered);".into(), None)?
            .receive()
            .await?;
        assert!(retry.error.is_none());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&retry.result_json)?["status"],
            "completed"
        );
        worker.shutdown();
        Ok(())
    }
}

#[test]
fn reject_invalid_client_frames() {
    let script = Submission {
        id: 0,
        src: String::new(),
        globals: String::new(),
        generation: 0,
        lookup_generation: 0,
        timing: None,
    };
    for frame in [
        Client::Start(Default::default()),
        Client::Lookup(Default::default()),
        Client::Compiled(rpc::Compilation {
            diagnostics: b"[]".to_vec(),
            module: None,
        }),
        Client::Compiled(rpc::Compilation {
            diagnostics: b"[]".to_vec(),
            module: Some(rpc::ScriptModule {
                js: " ".repeat(1024 * 1024 + 1),
                ..Default::default()
            }),
        }),
    ] {
        assert!(compile(&script, None, false, Box::new(move |_| Ok(frame.clone()))).is_err());
    }
}
