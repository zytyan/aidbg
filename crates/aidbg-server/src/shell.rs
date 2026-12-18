//! Non-interactive commands run independently of the session's ptrace worker.
use crate::{Result, rpc::ShellRequest};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};
use std::{
    io, os::{fd::OwnedFd, unix::process::{CommandExt, ExitStatusExt}},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, net::unix::pipe::Receiver};

const STREAM_LIMIT: usize = 64 * 1024;

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    truncated: bool,
}

impl Output {
    async fn drain(&mut self, pipe: impl Into<OwnedFd>) -> io::Result<()> {
        let mut reader = Receiver::from_owned_fd(pipe.into())?;
        let mut buffer = [0; 8192];
        loop {
            let n = reader.read(&mut buffer).await?;
            if n == 0 { return Ok(()) }
            let keep = n.min(STREAM_LIMIT - self.bytes.len());
            self.bytes.extend_from_slice(&buffer[..keep]);
            self.truncated |= n > keep;
        }
    }
}

struct Group(Option<Child>);

impl Drop for Group {
    fn drop(&mut self) {
        // Cancellation, a pipe error or timeout. Hold the unreaped leader until
        // killpg so its pid cannot be reused by an unrelated process group.
        if let Some(mut child) = self.0.take() {
            let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
            tokio::task::spawn_blocking(move || child.wait());
        }
    }
}

pub async fn run(args: &ShellRequest) -> Result<Value> {
    if args.command.trim().is_empty() { return Err("shell needs a non-empty command".into()) }
    let timeout = args.timeout_ms.unwrap_or(10_000);
    if timeout == 0 { return Err("timeout_ms must be positive".into()) }
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(&args.command).process_group(0)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(cwd) = &args.cwd { cmd.current_dir(cwd); }
    if let Some(mask) = crate::wait::child_signal_mask() {
        // The server routes SIGCHLD through signalfd. Undo its mask in sh.
        unsafe { cmd.pre_exec(move || {
            if nix::libc::sigprocmask(nix::libc::SIG_UNBLOCK, mask.as_ref(), std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }); }
    }
    let start = Instant::now();
    let mut group = Group(Some(cmd.spawn()?));
    let child = group.0.as_mut().unwrap();
    let mut out = Output::default();
    let mut err = Output::default();
    let wait = async {
        tokio::try_join!(out.drain(child.stdout.take().unwrap()), err.drain(child.stderr.take().unwrap()))?;
        // SIGCHLD belongs to the debugger, so wait only on this pid.
        loop {
            if let Some(status) = child.try_wait()? { return Ok::<_, io::Error>(status) }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let status = match tokio::time::timeout(Duration::from_millis(timeout.into()), wait).await {
        Ok(result) => {
            let status = result?;
            group.0.take();
            Some(status)
        }
        Err(_) => None,
    };
    drop(group);
    Ok(json!({
        "stdout": String::from_utf8_lossy(&out.bytes),
        "stderr": String::from_utf8_lossy(&err.bytes),
        "stdout_truncated": out.truncated, "stderr_truncated": err.truncated,
        "exit_code": status.and_then(|s| s.code()), "signal": status.and_then(|s| s.signal()),
        "timed_out": status.is_none(), "elapsed_ms": start.elapsed().as_millis(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_a_request_stops_the_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let started = dir.path().join("started");
        let request = ShellRequest {
            command: "(touch started; sleep .4; touch leaked) & wait".into(),
            cwd: Some(dir.path().to_str().unwrap().into()),
            timeout_ms: None,
        };
        let task = tokio::spawn(async move { run(&request).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !started.exists() { tokio::time::sleep(Duration::from_millis(5)).await; }
        }).await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!dir.path().join("leaked").exists());
    }
}
