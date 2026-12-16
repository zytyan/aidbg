use crate::Result;
use std::path::Path;
use tonic::transport::{Channel, Endpoint};

pub use aidbg_model::requests::*;
tonic::include_proto!("aidbg");

pub const MAX_DOCUMENT: usize = 16 * 1024 * 1024;
pub const MAX_RPC: usize = MAX_DOCUMENT + 4096;
pub type Client = debugger_client::DebuggerClient<Channel>;

#[cfg(unix)]
pub async fn connect_unix(socket: &Path) -> Result<Client> {
    if !socket.is_absolute() {
        return Err(crate::error("use an absolute socket path"));
    }
    let path = socket.to_owned();
    let channel = Endpoint::from_static("http://localhost")
        .connect_timeout(std::time::Duration::from_secs(3))
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async move {
                tokio::net::UnixStream::connect(path)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        }))
        .await?;
    Ok(client(channel))
}
pub fn endpoint(socket: Option<&Path>, tcp: Option<&str>) -> Result<Option<Endpoint>> {
    if let Some(tcp) = tcp {
        let endpoint = Endpoint::try_from(tcp.to_owned())?;
        let uri = endpoint.uri();
        let host = uri.host().unwrap_or_default();
        if uri.scheme_str() != Some("http")
            || host.is_empty()
            || uri
                .authority()
                .is_some_and(|authority| authority.as_str().contains('@'))
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified())
            || uri.port_u16().is_none_or(|port| port == 0)
            || uri
                .path_and_query()
                .is_some_and(|path| path.as_str() != "/")
        {
            return Err(crate::error(
                "use endpoint http://HOST:PORT with a reachable server address",
            ));
        }
        return Ok(Some(
            endpoint.connect_timeout(std::time::Duration::from_secs(3)),
        ));
    }
    if socket.is_some() {
        Err(crate::error(
            "socket requires Linux. Use endpoint for a TCP connection.",
        ))
    } else {
        Ok(None)
    }
}

fn client(channel: Channel) -> Client {
    Client::new(channel)
        .max_decoding_message_size(MAX_RPC)
        .max_encoding_message_size(MAX_RPC)
}

pub async fn connect(endpoint: Endpoint) -> Result<Client> {
    Ok(client(endpoint.connect().await?))
}
impl From<ElfInfoRequest> for aidbg_model::native::ElfInfoRequest {
    fn from(r: ElfInfoRequest) -> Self {
        Self {
            path: r.path,
            view: r.view,
            r#type: r.r#type,
            name: r.name,
            address: r.address,
            limit: r.limit,
            offset: r.offset,
            module: r.module,
            instance: r.instance,
            runtime: r.runtime,
        }
    }
}
impl From<SessionSnapshotRequest> for aidbg_model::native::SessionSnapshotRequest {
    fn from(r: SessionSnapshotRequest) -> Self {
        Self {
            tid: r.tid,
            context: r.context,
            stop_timeout_ms: r.stop_timeout_ms,
            danger_resolve_symbols_while_paused: r.danger_resolve_symbols_while_paused,
            frame_limit: r.frame_limit,
            thread_limit: r.thread_limit,
        }
    }
}
impl From<RunProcessRequest> for aidbg_model::native::RunProcessRequest {
    fn from(r: RunProcessRequest) -> Self {
        Self {
            path: r.path,
            arg: r.arg,
            pause: r.pause.unwrap_or(true),
        }
    }
}
impl From<OpenCoreRequest> for aidbg_model::native::OpenCoreRequest {
    fn from(r: OpenCoreRequest) -> Self {
        Self {
            path: r.path,
            executable: r.executable,
            debug_symbols: r.debug_symbols,
            btf: r.btf,
        }
    }
}

pub fn message_size(message: &impl prost::Message) -> usize {
    message.encoded_len()
}
