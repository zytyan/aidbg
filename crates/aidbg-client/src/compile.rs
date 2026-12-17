use super::*;
use aidbg_model::{TypeOrigin, TypeTsDef};
use aidbg_oxc::compiler::Compiler;
use script_client::Body as Out;
use script_server::Body as In;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;

type Rpc<T> = std::result::Result<T, Status>;
enum Step {
    Lookup(TypeQueries, oneshot::Sender<TypeAnswers>),
    Done(Out),
}

struct Job {
    src: String,
    context: CompileContext,
    steps: mpsc::Sender<Step>,
}

// Compiler snapshots stay on a dedicated thread. A dropped RPC closes the
// query channel, so a cancelled check can't block the next submission.
#[derive(Default)]
pub(super) struct CompilerThread(Mutex<Option<mpsc::Sender<Job>>>);

impl CompilerThread {
    async fn submit(&self, job: Job) -> Rpc<()> {
        let mut slot = self.0.lock().await;
        if slot.as_ref().is_none_or(|s| s.is_closed()) {
            let (tx, mut rx) = mpsc::channel::<Job>(1);
            std::thread::Builder::new()
                .name("aidbg-oxc".into())
                .stack_size(8 * 1024 * 1024)
                .spawn(move || {
                    let declarations = format!(
                        "{}\n{}",
                        script_types::declarations(),
                        script_types::NODE_DECLARATIONS
                    );
                    let mut compiler = Compiler::new(&declarations);
                    while let Some(job) = rx.blocking_recv() {
                        if job.steps.is_closed() {
                            continue;
                        }
                        let out = match &mut compiler {
                            Ok(c) => {
                                compile(c, &job).unwrap_or_else(|e| Out::Failure(e.to_string()))
                            }
                            Err(e) => Out::Failure(e.to_string()),
                        };
                        let _ = job.steps.blocking_send(Step::Done(out));
                    }
                })
                .map_err(|e| Status::internal(e.to_string()))?;
            *slot = Some(tx);
        }
        slot.as_ref()
            .unwrap()
            .send(job)
            .await
            .map_err(|_| Status::internal("compiler exited"))
    }
}

fn compile(c: &mut Compiler, job: &Job) -> Result<Out> {
    let (diagnostics, module) =
        c.session_compile(&job.src, &job.context.globals, job.context.id, |queries| {
            let items = queries
                .iter()
                .map(|(origin, name, prefix)| TypeQuery {
                    btf: *origin == TypeOrigin::Btf,
                    name: name.clone(),
                    prefix: prefix.clone(),
                })
                .collect();
            let (tx, rx) = oneshot::channel();
            job.steps
                .blocking_send(Step::Lookup(TypeQueries { items }, tx))
                .map_err(|_| "script cancelled")?;
            Ok(rx
                .blocking_recv()?
                .items
                .into_iter()
                .map(|a| {
                    a.error.is_none().then_some(TypeTsDef {
                        ty: a.ty,
                        definitions: a.definitions,
                    })
                })
                .collect())
        })?;
    Ok(Out::Compiled(Compilation {
        diagnostics: serde_json::to_vec(&diagnostics)?,
        module: module.map(|(js, declarations, map)| ScriptModule {
            js,
            declarations,
            map,
        }),
    }))
}

async fn receive(stream: &mut tonic::Streaming<ScriptServer>) -> Rpc<In> {
    stream
        .message()
        .await?
        .and_then(|m| m.body)
        .ok_or_else(|| Status::unavailable("script stream ended"))
}
async fn send(tx: &mpsc::Sender<ScriptClient>, body: Out) -> Rpc<()> {
    tx.send(ScriptClient { body: Some(body) })
        .await
        .map_err(|_| Status::unavailable("script stream closed"))
}

impl Connection {
    pub(super) async fn compile_script(
        &self,
        request: RunScriptRequest,
    ) -> Rpc<tonic::Response<ToolReply>> {
        let src = match &request.source {
            Some(run_script_request::Source::Src(s)) => Some(s.clone()),
            _ => None,
        };
        let (tx, rx) = mpsc::channel(1);
        send(&tx, Out::Start(request)).await?;
        let mut stream = self
            .client
            .clone()
            .script_compile(self.request(ReceiverStream::new(rx)))
            .await?
            .into_inner();
        let mut context = match receive(&mut stream).await? {
            In::Context(c) => c,
            In::Reply(r) => return Ok(tonic::Response::new(*r)),
            _ => return Err(Status::internal("expected compiler context")),
        };
        let src = src
            .or_else(|| context.source.take())
            .filter(|s| s.len() <= 65536)
            .ok_or_else(|| Status::internal("invalid compiler source"))?;
        let script=context.id;
        let call=tools::REQUEST.try_with(|r|r.call).ok().flatten().or_else(web::call_id);
        if let Some(feed)=&self.feed {
            feed.log.data("source",json!({"session_id":feed.session,"call":call,"script":script,"src":src,"globals":context.globals}));
        }
        let (steps, mut results) = mpsc::channel(1);
        self.compiler
            .submit(Job {
                src,
                context,
                steps,
            })
            .await?;
        loop {
            match results
                .recv()
                .await
                .ok_or_else(|| Status::internal("compiler exited"))?
            {
                Step::Lookup(q, reply) => {
                    send(&tx, Out::Lookup(q)).await?;
                    match receive(&mut stream).await? {
                        In::Types(a) => {
                            let _ = reply.send(a);
                        }
                        In::Reply(r) => return Ok(tonic::Response::new(*r)),
                        _ => return Err(Status::internal("expected type answers")),
                    }
                }
                Step::Done(body) => {
                    if let Some(feed)=&self.feed {
                        let result=match &body {
                            Out::Compiled(c)=>json!({"compiled":c.module.is_some(),"diagnostics":serde_json::from_slice::<Value>(&c.diagnostics).ok()}),
                            Out::Failure(message)=>json!({"error":message}),
                            _=>Value::Null,
                        };
                        feed.log.data("check",json!({"session_id":feed.session,"call":call,"script":script,"result":result}));
                    }
                    send(&tx, body).await?;
                    break;
                }
            }
        }
        drop(tx);
        match receive(&mut stream).await? {
            In::Reply(r) => Ok(tonic::Response::new(*r)),
            _ => Err(Status::internal("expected script reply")),
        }
    }
}
