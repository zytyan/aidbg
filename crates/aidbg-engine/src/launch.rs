use crate::Result;
use nix::{errno::Errno, libc};
use std::{
    ffi::{CStr, CString},
    io::{self, PipeReader, PipeWriter},
    os::fd::{AsRawFd, BorrowedFd},
};

/// The parent releases the child after seizing it. The error pipe closes on exec.
pub(crate) fn fork_for_exec(
    executable: &CStr,
    arguments: &[CString],
    environment: Option<&[CString]>,
    directory: Option<&CStr>,
    stdio: [BorrowedFd<'_>; 3],
) -> Result<(i32, PipeWriter, PipeReader)> {
    let argv: Vec<_> = std::iter::once(executable.as_ptr())
        .chain(arguments.iter().map(|arg| arg.as_ptr()))
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let envp = environment.map(|entries| {
        entries
            .iter()
            .map(|entry| entry.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect::<Vec<_>>()
    });
    let (gate, release) = io::pipe()?;
    let (report, writer) = io::pipe()?;
    // Reserve descriptors above stderr before fork so dup2 cannot overwrite a source.
    use std::os::fd::{FromRawFd, OwnedFd};
    fn reserve(fd: i32) -> Result<OwnedFd> {
        let fd = Errno::result(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) })?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    let stdio = [
        reserve(stdio[0].as_raw_fd())?,
        reserve(stdio[1].as_raw_fd())?,
        reserve(stdio[2].as_raw_fd())?,
    ];
    let writer = reserve(writer.as_raw_fd())?;
    fn retry(mut f: impl FnMut() -> isize) -> isize {
        loop {
            let n = f();
            if n >= 0 || Errno::last() != Errno::EINTR {
                return n;
            }
        }
    }
    let child_mask = crate::wait::child_signal_mask();
    let pid = Errno::result(unsafe { libc::fork() })?;
    if pid == 0 {
        // Only async-signal-safe operations until exec or _exit.
        unsafe {
            if let Some(mask) = &child_mask {
                libc::sigprocmask(libc::SIG_UNBLOCK, mask.as_ref(), std::ptr::null_mut());
            }
            libc::close(release.as_raw_fd());
            libc::close(report.as_raw_fd());
            let mut token = 0u8;
            if retry(|| libc::read(gate.as_raw_fd(), (&mut token as *mut u8).cast(), 1)) != 1
                || token != 1
            {
                libc::_exit(127);
            }
            libc::close(gate.as_raw_fd());
            if stdio
                .iter()
                .enumerate()
                .all(|(to, from)| retry(|| libc::dup2(from.as_raw_fd(), to as i32) as isize) >= 0)
                && directory.is_none_or(|path| libc::chdir(path.as_ptr()) == 0)
            {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                match envp {
                    Some(ref env) => libc::execve(executable.as_ptr(), argv.as_ptr(), env.as_ptr()),
                    None => libc::execv(executable.as_ptr(), argv.as_ptr()),
                };
            }
            let errno = Errno::last_raw().to_ne_bytes();
            retry(|| libc::write(writer.as_raw_fd(), errno.as_ptr().cast(), errno.len()));
            libc::_exit(127);
        }
    }
    Ok((pid, release, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::{
        sys::wait::{WaitStatus, waitpid},
        unistd::Pid,
    };
    use std::{
        fs::File,
        io::{Read, Write},
        os::{fd::AsFd, unix::ffi::OsStrExt},
    };

    #[test]
    fn one_shot_launch_preserves_arguments_environment_and_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("input"), "working directory")?;
        let cwd = CString::new(directory.path().as_os_str().as_bytes())?;
        let input = File::open("/dev/null")?;
        let (mut output, writer) = io::pipe()?;
        let args = [
            "-c",
            r#"printf '%s/%s/' "$AIDBG_TEST_ENV" "$1"; cat input"#,
            "sh",
            "two words",
        ]
        .map(CString::new);
        let args = args
            .into_iter()
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let environment = [CString::new("AIDBG_TEST_ENV=explicit")?];
        let (pid, mut release, mut errors) = fork_for_exec(
            c"/bin/sh",
            &args,
            Some(&environment),
            Some(&cwd),
            [input.as_fd(), writer.as_fd(), writer.as_fd()],
        )?;
        drop(writer);
        release.write_all(&[1])?;
        drop(release);
        let pid = Pid::from_raw(pid);
        assert_eq!(waitpid(pid, None)?, WaitStatus::Exited(pid, 0));
        let mut errno = Vec::new();
        errors.read_to_end(&mut errno)?;
        assert!(errno.is_empty());
        let mut text = String::new();
        output.read_to_string(&mut text)?;
        assert_eq!(text, "explicit/two words/working directory");
        Ok(())
    }
}
