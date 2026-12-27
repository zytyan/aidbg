use aidbg::{
    Result,
    rpc::{
        debugger_server::{Debugger, DebuggerServer},
        *,
    },
    script::session::{Command, Worker},
};
use aidbg_server as aidbg;
use clap::Parser;
use std::{
    collections::BTreeMap,
    fs, io,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, UnixListener};
use tokio_stream::wrappers::{TcpListenerStream, UnixListenerStream};
use tonic::{Request, Response, Status, transport::Server};

const LEASE: Duration = Duration::from_secs(60 * 60);
const MAX_SESSIONS: usize = 16;
type Reply = std::result::Result<Response<ToolReply>, Status>;

#[derive(Parser)]
#[command(version = aidbg::BUILD_VERSION)]
struct Args {
    #[arg(long, required_unless_present = "listen")]
    socket: Option<PathBuf>,
    #[arg(long)]
    listen: Option<SocketAddr>,
    #[arg(long)]
    state_dir: PathBuf,
}

struct Lease {
    audit: Arc<aidbg::audit::Log>,
    id: String,
    renewed: Instant,
    worker: Option<Worker>,
}

impl Lease {
    fn keep(&mut self) -> bool {
        if self.worker.as_ref().is_some_and(Worker::calling) {
            self.renewed = Instant::now();
        }
        self.renewed.elapsed() < LEASE
    }
}

struct Service {
    state_dir: PathBuf,
    sessions: Mutex<BTreeMap<[u8; 32], Lease>>,
}

impl Service {
    fn lease<'a>(
        request: &Request<impl Sized>,
        sessions: &'a mut BTreeMap<[u8; 32], Lease>,
        create: Option<bool>,
    ) -> std::result::Result<&'a mut Lease, Status> {
        let token = request
            .metadata()
            .get("aidbg-session")
            .and_then(|value| value.to_str().ok())
            .filter(|token| {
                (24..=128).contains(&token.len())
                    && token
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            .ok_or_else(|| Status::invalid_argument("a valid aidbg-session token is required"))?;
        sessions.retain(|_, lease| lease.keep());
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let exists = sessions.contains_key(&key);
        match (create, exists) {
            (Some(false) | None, false) => {
                return Err(Status::not_found(
                    "The debugger session expired or the server restarted. Call connect with new_session=true to start a new session, then select the target again.",
                ));
            }
            (Some(true), true) => {
                return Err(Status::already_exists(
                    "This session already exists. Call connect with its token and omit new_session to resume it.",
                ));
            }
            _ => {}
        }
        if sessions.len() >= MAX_SESSIONS && !exists {
            return Err(Status::resource_exhausted("too many debugger sessions"));
        }
        let now = Instant::now();
        let lease = sessions.entry(key).or_insert_with(|| {
            let id = key[..8].iter().map(|byte| format!("{byte:02x}")).collect();
            Lease {
                audit: Arc::default(),
                id,
                renewed: now,
                worker: None,
            }
        });
        if create.is_some() { lease.renewed = now; }
        Ok(lease)
    }

    fn command_lease<'a>(
        request: &Request<impl Sized>,
        sessions: &'a mut BTreeMap<[u8; 32], Lease>,
    ) -> std::result::Result<&'a mut Lease, Status> {
        Self::lease(request, sessions, Some(false))
    }

    async fn command<T>(&self, request: Request<T>, command: impl FnOnce(T) -> Command) -> Reply {
        let receiver = self.enqueue(request, command)?;
        let reply = receiver.receive().await.map_err(internal)?;
        Ok(Response::new(reply))
    }
    fn enqueue<T>(
        &self,
        request: Request<T>,
        command: impl FnOnce(T) -> Command,
    ) -> std::result::Result<aidbg::script::session::Request, Status> {
        let receiver = {
            let mut sessions = self.sessions.lock().map_err(internal)?;
            let lease = Self::command_lease(&request, &mut sessions)?;
            let worker = match &mut lease.worker {
                Some(worker) => worker,
                slot => slot.insert(
                    Worker::start_with_audit(self.state_dir.clone(), lease.id.clone(), lease.audit.clone()).map_err(internal)?,
                ),
            };
            let call = request.metadata().get("aidbg-call").and_then(|v|v.to_str().ok())
                .filter(|s|s.len()<=64).map(Arc::from);
            worker
                .request_traced(command(request.into_inner()),call)
                .map_err(internal)?
        };
        Ok(receiver)
    }
}

fn internal(err: impl std::fmt::Display) -> Status {
    eprintln!("aidbg-server: {err}");
    Status::internal("debugger service failed")
}

#[tonic::async_trait]
impl Debugger for Service {
    async fn read_audit(&self, request:Request<AuditCursor>) -> std::result::Result<Response<AuditBatch>, Status> {
        let log = {
            let mut sessions=self.sessions.lock().map_err(internal)?;
            // Observers may neither create sessions nor keep abandoned targets attached.
            Self::lease(&request,&mut sessions,None)?.audit.clone()
        };
        let cursor=request.into_inner();
        let unix_us=log.unix_us;
        let (rows,through,more)=tokio::task::spawn_blocking(move || log.read(cursor.after,cursor.end)).await.map_err(internal)?;
        Ok(Response::new(AuditBatch{rows,through,more,unix_us}))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> std::result::Result<Response<HeartbeatReply>, Status> {
        let mut sessions = self.sessions.lock().map_err(internal)?;
        if request.get_ref().c_protocol != aidbg::C_PROTOCOL {
            return Err(Status::failed_precondition("C scripting protocol mismatch. Upgrade the aidbg client and server together."));
        }
        let lease = Self::lease(
            &request,
            &mut sessions,
            Some(request.get_ref().create_session.unwrap_or(false)),
        )?;
        if let Some(worker) = &lease.worker { worker.heartbeat(); }
        Ok(Response::new(HeartbeatReply {
            server_version: Some(aidbg::BUILD_VERSION.into()),
            c_protocol: aidbg::C_PROTOCOL,
        }))
    }
    async fn run(&self, request: Request<RunProcessRequest>) -> Reply {
        self.command(request, Command::Run).await
    }
    async fn status(&self, request: Request<HeartbeatRequest>) -> Reply {
        self.command(request, |_| Command::Status).await
    }
    async fn attach(&self, request: Request<AttachRequest>) -> Reply {
        self.command(request, |args| Command::Attach(args.pid, args.scratchpad))
            .await
    }
    async fn gdb(&self, request: Request<GdbRequest>) -> Reply {
        self.command(request, Command::Gdb)
            .await
    }
    async fn decide_signal(&self, request: Request<SignalRequest>) -> Reply {
        self.command(request, Command::DecideSignal).await
    }
    type CRunStream =
        tokio_stream::wrappers::ReceiverStream<std::result::Result<ScriptFrame, Status>>;
    async fn c_run(
        &self,
        request: Request<CRunRequest>,
    ) -> std::result::Result<Response<Self::CRunStream>, Status> {
        use script_frame::Body;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let audit = if request.get_ref().audit_check {
            let sender = tx.clone();
            Some(Box::new(move |record| {
                // First of at most two frames. Never block the checker on I/O.
                let _ = sender.try_send(Ok(ScriptFrame { body: Some(Body::Audit(record)) }));
            }) as aidbg::script::session::CheckObserver)
        } else {
            None
        };
        let pending = self.enqueue(request, |args| Command::CRun(args, audit))?;
        tokio::spawn(async move {
            tokio::select! {
                _ = tx.closed() => (),
                result = pending.receive() => {
                    let frame = result.map(|reply| ScriptFrame {
                        body: Some(Body::Reply(Box::new(reply))),
                    }).map_err(internal);
                    let _ = tx.send(frame).await;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
    }
    async fn script_wait(&self, request: Request<WaitScriptRequest>) -> Reply {
        self.command(request, Command::ScriptWait).await
    }
    async fn shell(&self, request: Request<ShellRequest>) -> Reply {
        {
            let mut sessions = self.sessions.lock().map_err(internal)?;
            Self::command_lease(&request, &mut sessions)?;
        }
        // Keep the ptrace worker free to process stops while the command runs.
        let result = aidbg::shell::run(request.get_ref()).await;
        self.command(request, |_| Command::Shell(result)).await
    }
    async fn core_open(&self, request: Request<OpenCoreRequest>) -> Reply {
        self.command(request, Command::Core).await
    }
    async fn script_cancel(&self, request: Request<CancelScriptRequest>) -> Reply {
        self.command(request, |args| Command::ScriptCancel(args.script_id)).await
    }
    async fn c_clear(&self, request: Request<ClearCRequest>) -> Reply {
        self.command(request, |_| Command::CClear).await
    }
    async fn snapshot(&self, request: Request<SessionSnapshotRequest>) -> Reply {
        self.command(request, Command::Snapshot).await
    }
    async fn snapshot_symbols(&self, request: Request<SessionSnapshotSymbolsRequest>) -> Reply {
        self.command(request, |args| Command::SnapshotSymbols(args.snapshot_id))
            .await
    }

}

struct Socket(PathBuf, u64, u64);
impl Drop for Socket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.0)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == (self.1, self.2))
        {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn private_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { nix::libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(
            io::Error::other("expected a directory owned by this user with mode 0700").into(),
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    aidbg::script::session::start_server_notifications()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

mod transport;
async fn serve() -> Result<()> {
    let args = Args::parse();
    private_dir(&args.state_dir)?;
    let tcp = match args.listen {
        Some(address) => Some(TcpListener::bind(address).await?),
        None => None,
    };
    if let Some(tcp) = &tcp
        && args.listen.is_some_and(|addr| addr.port() == 0)
    {
        eprintln!("Listening on {}", tcp.local_addr()?);
    }
    let unix = args
        .socket
        .map(|path| -> Result<_> {
            if !path.is_absolute() {
                return Err(io::Error::other("use an absolute socket path").into());
            }
            private_dir(
                path.parent()
                    .ok_or_else(|| io::Error::other("socket has no parent"))?,
            )?;
            let listener = UnixListener::bind(&path)?;
            let meta = fs::symlink_metadata(&path)?;
            let socket = Socket(path, meta.dev(), meta.ino());
            fs::set_permissions(&socket.0, fs::Permissions::from_mode(0o600))?;
            Ok((listener, socket))
        })
        .transpose()?;

    let service = Arc::new(Service {
        state_dir: args.state_dir,
        sessions: Mutex::default(),
    });
    let weak = Arc::downgrade(&service);
    let janitor = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        loop {
            interval.tick().await;
            let Some(service) = weak.upgrade() else { break };
            if let Ok(mut sessions) = service.sessions.lock() {
                sessions.retain(|_, lease| lease.keep());
            }
        }
    });
    let router = || {
        Server::builder()
            .concurrency_limit_per_connection(32)
            .max_concurrent_streams(64)
            .add_service(
                DebuggerServer::from_arc(service.clone())
                    .max_decoding_message_size(MAX_RPC)
                    .max_encoding_message_size(MAX_RPC),
            )
    };
    let (shutdown, signal) = tokio::sync::watch::channel(false);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let monitor = tokio::spawn(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
        let _ = shutdown.send(true);
    });
    async fn wait(mut signal: tokio::sync::watch::Receiver<bool>) {
        let _ = signal.wait_for(|stop| *stop).await;
    }
    let unix_service = async {
        if let Some((listener, _socket)) = unix {
            router()
                .serve_with_incoming_shutdown(
                    transport::bounded(tokio_stream::StreamExt::filter(
                        UnixListenerStream::new(listener),
                        |r| {
                            r.as_ref().map_or(true, |s| {
                                s.peer_cred()
                                    .is_ok_and(|c| c.uid() == unsafe { nix::libc::geteuid() })
                            })
                        },
                    )),
                    wait(signal.clone()),
                )
                .await?;
        }
        Ok::<_, tonic::transport::Error>(())
    };
    let tcp_service = async {
        if let Some(listener) = tcp {
            router()
                .serve_with_incoming_shutdown(
                    transport::bounded(TcpListenerStream::new(listener)),
                    wait(signal.clone()),
                )
                .await?;
        }
        Ok::<_, tonic::transport::Error>(())
    };
    let result = tokio::try_join!(unix_service, tcp_service);
    monitor.abort();
    janitor.abort();
    for lease in std::mem::take(
        &mut *service
            .sessions
            .lock()
            .map_err(|_| io::Error::other("session store poisoned"))?,
    )
    .into_values()
    {
        if let Some(worker) = lease.worker {
            worker.shutdown();
        }
    }
    result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn idle_hour_releases_the_attached_target() -> Result<()> {
        let mut request = Request::new(HeartbeatRequest::default());
        request.metadata_mut().insert("aidbg-session", "fixture-idle-lease-12345678".parse()?);
        let mut sessions = BTreeMap::new();
        let dir = tempfile::tempdir()?;
        let lease = Service::lease(&request, &mut sessions, Some(true))?;
        let worker = Worker::start(dir.path().into(), lease.id.clone())?;
        let mut child = std::process::Command::new("/bin/sleep").arg("5").spawn()?;
        let pid = child.id() as i32;
        let traced = || -> io::Result<bool> {
            let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
            Ok(status.lines().any(|line|line.strip_prefix("TracerPid:").is_some_and(|v|v.trim()!="0")))
        };
        worker.request(Command::Attach(pid, Some(false)))?.receive().await?;
        assert!(traced()?);
        lease.worker = Some(worker);

        // Age only this lease. Audit reads must not extend it. A reconnect does.
        lease.renewed = Instant::now() - Duration::from_secs(3599);
        let old = lease.renewed;
        assert_eq!(Service::lease(&request, &mut sessions, None)?.renewed, old);
        let resumed = Service::command_lease(&request, &mut sessions)?;
        assert!(resumed.renewed > old && traced()?);
        resumed.renewed = Instant::now() - Duration::from_secs(3600);
        assert_eq!(Service::command_lease(&request, &mut sessions).err().unwrap().code(), tonic::Code::NotFound);
        let end = Instant::now() + Duration::from_secs(2);
        while traced()? && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!traced()? && child.try_wait()?.is_none());
        child.kill()?;
        child.wait()?;
        Ok(())
    }

    #[test]
    fn strict_session_cannot_be_recreated_by_resume_or_command() {
        let token = "fixture-session-token-123456";
        let mut request = Request::new(HeartbeatRequest::default());
        request
            .metadata_mut()
            .insert("aidbg-session", token.parse().unwrap());

        let mut sessions = BTreeMap::new();

        assert_eq!(
            Service::lease(&request, &mut sessions, Some(false))
                .err()
                .unwrap()
                .code(),
            tonic::Code::NotFound
        );
        Service::lease(&request, &mut sessions, Some(true)).unwrap();
        let lease=Service::lease(&request,&mut sessions,None).unwrap();
        lease.renewed=Instant::now()-Duration::from_secs(5);
        let before=lease.renewed;
        assert_eq!(Service::lease(&request,&mut sessions,None).unwrap().renewed,before);
        assert_eq!(
            Service::lease(&request, &mut sessions, Some(true))
                .err()
                .unwrap()
                .code(),
            tonic::Code::AlreadyExists
        );
        Service::command_lease(&request, &mut sessions)
            .unwrap()
            .renewed = Instant::now() - LEASE;
        assert_eq!(
            Service::command_lease(&request, &mut sessions)
                .err()
                .unwrap()
                .code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            Service::lease(&request, &mut sessions, Some(false))
                .err()
                .unwrap()
                .code(),
            tonic::Code::NotFound
        );
        assert!(sessions.is_empty());
    }
}
