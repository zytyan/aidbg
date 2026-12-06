use super::{Message, State, Wake, target::TypeSource};
use crate::{
    Result, error,
    script::{Diagnostic, compiler::Compiler},
    snapshot_timing::{self, Report},
};
use serde_json::Value;
use std::sync::{Arc, mpsc};
use tokio::sync::oneshot;

type Compilation = (Vec<Diagnostic>, Option<(String, String, String)>);

pub(super) struct Submission {
    pub id: u64,
    pub src: String,
    pub globals: String,
    pub response: Value,
    pub generation: u64,
    pub lookup_generation: u64,
    pub timing: Option<Report>,
}

pub(super) struct Checked {
    pub script: Submission,
    pub compiled: Result<Compilation>,
}

struct Job {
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
    pub fn new(declarations: String, wake: Arc<Wake>) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("aidbg-check".into())
            .spawn(move || {
                let _exit = NotifyOnExit(wake.clone());
                let jobs = rx;
                let mut compiler = Compiler::new(&declarations);
                for Job {
                    mut script,
                    types,
                    send,
                } in jobs
                {
                    if let Some(t) = &mut script.timing {
                        t.resume();
                    }
                    let compiled = snapshot_timing::measure("script_check", || {
                        compiler
                            .as_mut()
                            .map_err(|e| crate::error(e.to_string()))?
                            .session_compile(
                                &script.src,
                                &script.globals,
                                script.id,
                                |method, name, prefix| {
                                    let types = types.as_ref().ok_or_else(|| {
                                        aidbg_model::ModelError::new(
                                            aidbg_model::ErrorKind::NoTarget,
                                            "no target",
                                        )
                                    })?;
                                    let graph = if method == aidbg_model::TypeOrigin::Btf {
                                        types.resolve_btf_type(name)
                                    } else {
                                        snapshot_timing::measure("dwarf_query", || {
                                            types.resolve_dwarf_type(name)
                                        })
                                    }
                                    .map_err(|e| {
                                        aidbg_model::ModelError::new(
                                            aidbg_model::ErrorKind::Unavailable,
                                            e.to_string(),
                                        )
                                    })?;
                                    let (ty, definitions) = graph.typescript(prefix);
                                    Ok(aidbg_model::TypeTsDef { ty, definitions })
                                },
                            )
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
    ) -> Result<oneshot::Receiver<Checked>> {
        let (send, rx) = oneshot::channel();
        let types = state.target.as_ref().map(|target| target.type_source());
        if let Some(t) = &mut script.timing {
            t.park();
        }
        self.0
            .send(Job {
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
    async fn input_and_pending_js_progress_during_type_check() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "check-test".into())?;
        let script = |src: String| {
            worker.request(Command::Script(RunScriptRequest {
                source: Some(crate::rpc::run_script_request::Source::Src(src)),
                wait_ms: 5000,
                ..Default::default()
            }))
        };
        let prompt = script("await dbg.ask({},10000); export const answered = true;".into())?
            .receive()
            .await?;
        assert_eq!(prompt.waiting_inputs.len(), 1, "{prompt:?}");
        let handler = prompt.waiting_inputs[0].handler.clone();
        let check = script(format!("const items = [{}];", "1234,".repeat(10000)))?;
        let answer = worker.request(Command::Input(handler, Ok("yes".into())))?;
        assert!(answer.receive().await?.error.is_none());
        // Publishing the first module required pumping QJS before the second
        // check committed. The stale declaration snapshot must be rejected.
        let reply = check.receive().await?;
        assert!(
            reply
                .error
                .as_deref()
                .is_some_and(|s| s.contains("exports changed")),
            "{reply:?}"
        );
        let retry = script("console.log($.answered);".into())?.receive().await?;
        assert!(retry.error.is_none());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&retry.result_json)?["status"],
            "completed"
        );
        worker.shutdown();
        Ok(())
    }
}
