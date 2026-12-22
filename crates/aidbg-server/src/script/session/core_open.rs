use super::{Command, Message, State, Target, ToolReply, Wake};
use crate::{Result, error, rpc::OpenCoreRequest, script::core};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::oneshot;

type Opened = (Arc<core::Target>, Value);

pub(super) fn start(
    args: OpenCoreRequest,
    cancel: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    wake: Arc<Wake>,
) -> Result<oneshot::Receiver<Result<Opened>>> {
    let (send, receive) = oneshot::channel();

    std::thread::Builder::new()
        .name("aidbg-core-open".into())
        .spawn(move || {
            let check = || {
                if shutdown.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
                    Err(error("core open cancelled"))
                } else {
                    Ok(())
                }
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _timing = crate::snapshot_timing::begin("core_open", None);
                crate::snapshot_timing::measure("load_core", || {
                    Target::open_core(args.into(), &check)
                })
            }))
            .unwrap_or_else(|_| Err(error("core open worker failed")));
            let _ = send.send(result);
            wake.notify();
        })?;
    Ok(receive)
}

pub(super) struct Opening {
    call:Option<Arc<str>>,
    result: oneshot::Receiver<Result<Opened>>,
    reply: oneshot::Sender<ToolReply>,
    cancel: Arc<AtomicBool>,

    generation: u64,
}

impl Opening {
    pub fn new(
        call:Option<Arc<str>>,
        result: oneshot::Receiver<Result<Opened>>,
        reply: oneshot::Sender<ToolReply>,
        cancel: Arc<AtomicBool>,

        generation: u64,
    ) -> Self {
        Self {
            result,
            call,
            reply,
            cancel,
            generation,
        }
    }

    pub fn poll(&mut self) -> Option<Result<Opened>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(error("core open worker ended"))),
        }
    }

    pub fn commit(self, result: Result<Opened>, state: &mut State) -> Option<Message> {
        let _call=crate::audit::enter(self.call.clone());
        // The background job has finished and no longer observes this sender.
        let reply = self.reply;
        if reply.is_closed() {
            return None;
        }
        let result = result.and_then(|(core, mut info)| {
            state.require_idle_call()?;
            if state.generation != self.generation {
                return Err(error("target changed while opening core"));
            }
            info["released"] = serde_json::to_value(state.replace(Some(Target::Core(core))))
                .expect("serializable report");
            Ok(info)
        });
        Some(Message {
            call:self.call,
            cancel: self.cancel,
            command: Command::Result(result),
            reply,
            submitted: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, time::Duration};

    #[tokio::test]
    async fn status_bypasses_open_and_cancel_keeps_current_target() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let original = dir.path().join("original.core");
        let mut header = vec![0u8; 64];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16..18].copy_from_slice(&4u16.to_le_bytes());
        header[18..20].copy_from_slice(
            &(if cfg!(target_arch = "aarch64") {
                183u16
            } else {
                62
            })
            .to_le_bytes(),
        );
        header[20..24].copy_from_slice(&1u32.to_le_bytes());
        header[52..54].copy_from_slice(&64u16.to_le_bytes());
        std::fs::write(&original, &header)?;
        let long = dir.path().join("long.core.zst");
        let mut file = std::fs::File::create(&long)?;
        file.write_all(&zstd::stream::encode_all(header.as_slice(), 1)?)?;
        let block = zstd::stream::encode_all(vec![0u8; 1024 * 1024].as_slice(), 1)?;
        for _ in 0..8192 {
            file.write_all(&block)?;
        }
        drop(file);
        let worker = super::super::Worker::start(dir.path().into(), "core-test".into())?;
        let open = |path: &std::path::Path| {
            worker.request(Command::Core(OpenCoreRequest {
                path: path.display().to_string(),
                ..Default::default()
            }))
        };
        let original_reply = open(&original)?.receive().await?;
        assert_eq!(original_reply.error, None);
        let pending = open(&long)?;
        let barrier = worker.request(Command::Result(Ok(Value::Null)))?;
        let status = tokio::time::timeout(
            Duration::from_secs(3),
            worker.request(Command::Status)?.receive(),
        )
        .await??;
        assert!(String::from_utf8(status.result_json)?.contains("Opening core"));
        let before: Value = serde_json::from_slice(&status.elf_summary_json)?;
        assert_eq!(before["path"], original.to_str().unwrap());
        drop(pending);
        tokio::time::timeout(Duration::from_secs(3), barrier.receive()).await??;
        let status = worker.request(Command::Status)?.receive().await?;
        let after: Value = serde_json::from_slice(&status.elf_summary_json)?;
        assert_eq!(after, before);
        worker.shutdown();
        Ok(())
    }
}
