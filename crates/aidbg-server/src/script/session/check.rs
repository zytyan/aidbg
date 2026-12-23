use super::{Message, State, Wake, target::TypeSource};
use crate::{
    Result, error,
    rpc::ScriptAudit, script_types,
    script::Diagnostic,
    snapshot_timing::{self, Report},
};
use aidbg_model::{TypeOrigin, TypeTsDef};
use aidbg_oxc::compiler::{Compiler, TypeQueryError};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc};
use tokio::sync::oneshot;

type Compilation = (Vec<Diagnostic>, Option<(String, String, String)>);

use super::target::{api::Graph,cdef::Namespace};
type Prepared = Vec<(&'static str,String,Option<Graph>,Option<String>)>;

pub(super) struct Submission {
    pub namespace: Arc<Namespace>,
    pub type_revision:u64,
    pub prepared: Prepared,
    pub warnings: Vec<String>,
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

pub type CheckObserver = Box<dyn FnOnce(ScriptAudit) + Send>;

fn compile(
    compiler: &mut Compiler,
    script: &mut Submission,
    types: Option<TypeSource>,
    cancel: &AtomicBool,
) -> Result<Compilation> {
    let compiled = compiler.session_compile(&script.src, &script.globals, script.id, |queries| {
        if queries.len() > 1024 {
            return Err(error("too many type queries"));
        }
        let previous = script.namespace.clone();
        for (index,(origin,text,_)) in queries.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) { return Err(error("script cancelled")); }
            if *origin==TypeOrigin::Cdef {
                Arc::make_mut(&mut script.namespace).define(text,types.as_ref())
                    .map_err(|e| TypeQueryError(index,e.to_string()))?;
            }
        }
        if !Arc::ptr_eq(&previous, &script.namespace) && let Some(source) = &types {
            script.warnings = script.namespace.warnings_since(&previous, source);
        }
        let mut answers = Vec::with_capacity(queries.len());
        let mut size = 0;
        for (index,(origin, name, prefix)) in queries.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(error("script cancelled"));
            }
            let key = match origin {
                TypeOrigin::Cdef => { answers.push(None); continue },
                TypeOrigin::Global | TypeOrigin::Function => "symbol",
                TypeOrigin::Auto => "auto",
                TypeOrigin::Btf => "btf",
                TypeOrigin::Dwarf => "dwarf",
            };
            let result = snapshot_timing::measure("dwarf_query", ||
                script.namespace.resolve(types.as_ref(), *origin, name));
            let key = if key == "auto" && !script.namespace.imports_target()
                && script.namespace.contains(*origin, name) {
                "c"
            } else { key };
            // Preserve catchable errors for explicit queries without retrying
            // a failed scan on the session thread.
            let (graph,err)=match result{
                Ok(g)=>(Some(g),None),
                Err(e) if *origin == TypeOrigin::Auto => {
                    return Err(TypeQueryError(index, format!("Cannot resolve m[{name:?}]. {e} Use m.cdef for a local C declaration.")).into())
                }
                Err(e)=>(None,Some(e.to_string()))
            };
            let answer = graph.as_ref().map(|g| {
                let (ty, definitions) = g.typescript(prefix);
                size += ty.len() + definitions.len();
                TypeTsDef { ty, definitions }
            });
            if size > 3 * 1024 * 1024 {
                return Err(error("type answers too large"));
            }
            // Global addresses depend on current module mappings. Resolve them at the call site.
            if key != "symbol" { script.prepared.push((key,name.clone(),graph,err)); }
            answers.push(answer);
        }
        Ok(answers)
    })?;
    if let Some((js, declarations, map)) = &compiled.1
        && [js, declarations, map].iter().any(|s| s.len() > 1024 * 1024)
    {
        return Err(error("compiled module too large"));
    }
    Ok(compiled)
}

struct Job {
    cancel: Arc<AtomicBool>,
    observer: Option<CheckObserver>,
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
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let _exit = NotifyOnExit(wake.clone());
                let mut compiler = None;
                for Job {
                    mut script,
                    cancel,
                    observer,
                    types,
                    send,
                } in rx
                {
                    if send.is_closed() || cancel.load(Ordering::Relaxed) {
                        drop(send);
                        wake.notify();
                        continue;
                    }
                    if let Some(t) = &mut script.timing {
                        t.resume();
                    }
                    let compiled = snapshot_timing::measure("script_check", || {
                        // Parse the session-independent contract once, on first use.
                        let compiler = compiler.get_or_insert_with(|| {
                            Compiler::new(&format!("{}\n{}", script_types::declarations(), script_types::NODE_DECLARATIONS))
                        }).as_mut().map_err(|e| error(e.to_string()))?;
                        compile(compiler, &mut script, types, &cancel)
                    });
                    if let Some(t) = &mut script.timing {
                        t.park();
                    }
                    if let Some(observe) = observer {
                        let result = match &compiled {
                            Ok((diagnostics, module)) => serde_json::json!({
                                "compiled": module.is_some(), "diagnostics": diagnostics,
                            }),
                            Err(e) => serde_json::json!({"error":e.to_string()}),
                        };
                        observe(ScriptAudit {
                            id: script.id,
                            src: script.src.clone(),
                            globals: script.globals.clone(),
                            result_json: result.to_string().into_bytes(),
                        });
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
        cancel: Arc<AtomicBool>,
        observer: Option<CheckObserver>,
    ) -> Result<oneshot::Receiver<Checked>> {
        let (send, rx) = oneshot::channel();
        let types = state.target.as_ref().map(|target| target.type_source());
        if let Some(t) = &mut script.timing {
            t.park();
        }
        self.0
            .send(Job {
                cancel,
                observer,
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
            worker.request(Command::Script(
                RunScriptRequest {
                    source: Some(crate::rpc::run_script_request::Source::Src(src)),
                    result_wait_ms: 5000,
                    ..Default::default()
                },
                Some(Box::new(move |_| {
                    if let Some(gate) = gate {
                        gate.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
                    }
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

    #[tokio::test]
    async fn server_checks_before_running_without_a_client_compiler() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "local-check".into())?;
        let submit = |src: &str| worker.request(Command::Script(
            RunScriptRequest {
                source: Some(crate::rpc::run_script_request::Source::Src(src.into())),
                result_wait_ms: 5000,
                ..Default::default()
            }, None,
        ));
        let bad = submit("console.log('must not run'); dbg.unknown();")?.receive().await?;
        let rejected: serde_json::Value = serde_json::from_slice(&bad.result_json)?;
        assert_eq!(rejected["status"], "check_failed");
        assert!(rejected["diagnostics"][0]["source_line"].as_str().unwrap().contains("dbg.unknown"));
        assert!(bad.script_output.is_empty());
        let good = submit("export const n: number = 42; console.log(n);")?.receive().await?;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&good.result_json)?["status"], "completed");
        let next = submit("console.log($.n + 1);")?.receive().await?;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&next.result_json)?["status"], "completed");
        let output = next.script_output.iter().find(|row| !row.control).unwrap();
        let console: serde_json::Value = serde_json::from_slice(&output.json)?;
        assert_eq!(console["values"], serde_json::json!([43]));
        let file = dir.path().join("types.ts");
        std::fs::write(&file, "m.cdef('typedef struct { int code; } Header;');")?;
        let reply = worker.request(Command::Script(RunScriptRequest {
            source: Some(crate::rpc::run_script_request::Source::Server(file.to_string_lossy().into())),
            result_wait_ms: 5000,
            ..Default::default()
        }, None))?.receive().await?;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&reply.result_json)?["status"], "completed");
        for (src,expected) in [
            ("m.cdef('struct WithHeader { Header header; };'); if (m.WithHeader.$size !== 4) throw Error('layout');","completed"),
            ("m.cdef('struct HeaderB { int id; };') && true","check_failed"),
            ("console.log(m.HeaderB.$size)","check_failed"),
            ("function f(name:string) { return m.fromDwarf(name); }","check_failed"),
            ("m.cdef(`struct Node { int id; struct Node *next; };`); console.log(m.Node.$size)", "completed"),
            ("m.cdef(`struct List { struct Node *head; int n; };`); const l=m.List.at(0n); function id(): number {return l.head.$deref().id.$read()} console.log(m.List.offsetOf('n'))", "completed"),
            ("m.List.at(0n).head.$deref().typo.$read()", "check_failed"),
            ("m.cdef('struct Invalid { int a; };'); dbg.unknown()", "check_failed"),
            ("console.log(m.Invalid.$size)", "check_failed"),
            ("m.cdef('struct Node {long id;};')", "check_failed"),
            ("m.cdef('struct Node { int id; struct Node *next; };'); if (m['struct Node'].$size !== 16) throw Error('layout');", "completed"),
            ("if (true) m.cdef('struct A {int x;};');", "check_failed"),
            ("export const savedList = m.List; console.log(savedList.$size);", "completed"),
            ("if ((await m.resolve('List')) !== m.List || $.savedList !== m['struct List']) throw Error('descriptor identity');", "completed"),
            ("const decl = m.cdef; decl('struct B {int id;};');", "check_failed"),
            ("m.struct({x:m.i32()})","check_failed"),
        ]{
            let reply=submit(src)?.receive().await?;
            let json:serde_json::Value=serde_json::from_slice(&reply.result_json)?;
            assert_eq!(json["status"],expected,"{src} {json} {:?}",reply.script_output);
        }
        worker.shutdown();
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_check_never_reaches_quickjs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let worker = Worker::start(dir.path().into(), "cancel-check".into())?;
        let (ready, checked) = tokio::sync::oneshot::channel();
        let (resume, gate) = std::sync::mpsc::channel();
        let script = |src: &str, observer| worker.request(Command::Script(
            RunScriptRequest {
                source: Some(crate::rpc::run_script_request::Source::Src(src.into())),
                result_wait_ms: 5000,
                ..Default::default()
            }, observer,
        ));
        let request = script("console.log('cancelled');", Some(Box::new(move |record| {
            ready.send(record).unwrap();
            gate.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        })))?;
        let audit = checked.await?;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&audit.result_json)?["compiled"], true);
        drop(request);
        resume.send(())?;
        let next = script("console.log('next');", None)?.receive().await?;
        let output: Vec<_> = next.script_output.iter().filter(|r| !r.control)
            .map(|r| serde_json::from_slice::<serde_json::Value>(&r.json).unwrap()["text"].clone())
            .collect();
        assert_eq!(output, ["next"]);
        worker.shutdown();
        Ok(())
    }
}
