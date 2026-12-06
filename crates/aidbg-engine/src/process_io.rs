use crate::{Result, error};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    unistd::pipe2,
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

const LIMIT: usize = 1024 * 1024;
const TICK_LIMIT: usize = 64 * 1024;

struct Chunk {
    sequence: u64,
    stream: usize,
    text: String,
}

#[derive(Default)]
struct Cursor {
    next: u64,
    truncated: bool,
    dropped_bytes: usize,
}

struct Reader {
    file: Option<File>,
    incomplete: Vec<u8>,
}

pub struct ChildIo {
    pub stdin: OwnedFd,
    pub stdout: OwnedFd,
    pub stderr: OwnedFd,
}

pub struct ProcessIo {
    stdin: Option<File>,
    readers: [Reader; 2],
    chunks: VecDeque<Chunk>,
    cursors: [Cursor; 5],
    next: u64,
    size: usize,
}

impl ProcessIo {
    pub fn new() -> Result<(Self, ChildIo)> {
        let (child_stdin, stdin) = pipe2(OFlag::O_CLOEXEC)?;
        let (stdout, child_stdout) = pipe2(OFlag::O_CLOEXEC)?;
        let (stderr, child_stderr) = pipe2(OFlag::O_CLOEXEC)?;
        for fd in [&stdin, &stdout, &stderr] {
            let flags = OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL)?);
            fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        }
        let readers = [stdout, stderr].map(|fd| Reader {
            file: Some(fd.into()),
            incomplete: Vec::new(),
        });
        Ok((
            Self {
                stdin: Some(stdin.into()),
                readers,
                chunks: VecDeque::new(),
                cursors: std::array::from_fn(|_| Cursor::default()),
                next: 0,
                size: 0,
            },
            ChildIo {
                stdin: child_stdin,
                stdout: child_stdout,
                stderr: child_stderr,
            },
        ))
    }

    pub fn output_fds(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.readers
            .iter()
            .filter_map(|reader| reader.file.as_ref().map(AsFd::as_fd))
    }

    pub fn drain(&mut self) -> Result<()> {
        let mut bytes = [0; 8192];
        // Alternate the pipes so one noisy stream cannot hide the other.
        for _ in 0..TICK_LIMIT / (2 * bytes.len()) {
            let mut progress = false;
            for stream in 0..2 {
                let reader = &mut self.readers[stream];
                let Some(file) = &mut reader.file else {
                    continue;
                };
                let result = file.read(&mut bytes);
                let text = match result {
                    Ok(0) => {
                        reader.file = None;
                        String::from_utf8_lossy(&std::mem::take(&mut reader.incomplete))
                            .into_owned()
                    }
                    Ok(count) => {
                        progress = true;
                        let mut data = std::mem::take(&mut reader.incomplete);
                        data.extend_from_slice(&bytes[..count]);
                        let incomplete = data
                            .utf8_chunks()
                            .last()
                            .map(|chunk| chunk.invalid())
                            .filter(|invalid| {
                                std::str::from_utf8(invalid)
                                    .is_err_and(|err| err.error_len().is_none())
                            })
                            .map_or(0, <[u8]>::len);
                        reader.incomplete = data.split_off(data.len() - incomplete);
                        String::from_utf8_lossy(&data).into_owned()
                    }
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err.into()),
                };
                if !text.is_empty() {
                    let mut remaining = text.as_str();
                    while !remaining.is_empty() {
                        let end = remaining.floor_char_boundary(4096.min(remaining.len()));
                        let end = if end < remaining.len() {
                            remaining[..end].rfind('\n').map_or(end, |last| last + 1)
                        } else {
                            end
                        };
                        let (chunk, tail) = remaining.split_at(end);
                        self.push(stream, chunk.to_owned());
                        remaining = tail;
                    }
                }
            }
            if !progress {
                break;
            }
        }
        Ok(())
    }

    fn push(&mut self, stream: usize, text: String) {
        while self.size + text.len() > LIMIT {
            let Some(old) = self.chunks.pop_front() else {
                break;
            };
            self.size -= old.text.len();
            for (index, cursor) in self.cursors.iter_mut().enumerate() {
                if cursor.next <= old.sequence {
                    if index >= 2 || index == old.stream {
                        cursor.truncated = true;
                        cursor.dropped_bytes += old.text.len();
                    }
                    cursor.next = old.sequence + 1;
                }
            }
        }
        self.size += text.len();
        self.chunks.push_back(Chunk {
            sequence: self.next,
            stream,
            text,
        });
        self.next += 1;
    }

    pub fn write(&mut self, value: &str) -> Result<usize> {
        if value.len() > TICK_LIMIT {
            return Err(error("stdin write exceeds 64 KiB"));
        }
        let file = self
            .stdin
            .as_mut()
            .ok_or_else(|| error("target stdin is closed"))?;
        let written = loop {
            match file.write(value.as_bytes()) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        match written {
            Ok(count) => Ok(count),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(err) => Err(err.into()),
        }
    }

    pub fn close_input(&mut self) {
        self.stdin = None;
    }

    pub fn archive_output(&mut self) -> Self {
        Self {
            stdin: None,
            readers: std::array::from_fn(|_| Reader {
                file: None,
                incomplete: Vec::new(),
            }),
            chunks: std::mem::take(&mut self.chunks),
            cursors: std::mem::take(&mut self.cursors),
            next: self.next,
            size: std::mem::take(&mut self.size),
        }
    }

    pub fn read(&mut self, index: usize) -> crate::script::session::target::api::Stdio {
        let cursor = &mut self.cursors[index];
        let mut text = String::new();
        for chunk in self
            .chunks
            .iter()
            .filter(|chunk| chunk.sequence >= cursor.next)
        {
            if index >= 2 || index == chunk.stream {
                text.push_str(&chunk.text);
            }
        }
        cursor.next = self.next;
        cursor.dropped_bytes = 0;
        let eof = if index < 2 {
            self.readers[index].file.is_none()
        } else {
            self.readers.iter().all(|reader| reader.file.is_none())
        };
        crate::script::session::target::api::Stdio::Read {
            text,
            eof,
            truncated: std::mem::take(&mut cursor.truncated),
        }
    }

    pub fn mcp_output(&self, ordered: bool, budget: usize) -> (Value, u64) {
        let (parts, groups, next) = self.output_at(3, ordered, budget);
        let cursor = &self.cursors[3];
        let result = if ordered {
            #[derive(serde::Serialize)]
            struct Ordered {
                chunks: Groups,
                truncated: bool,
                dropped_bytes: usize,
                more: bool,
                more_bytes: usize,
            }
            let more_bytes = self
                .chunks
                .iter()
                .filter(|c| c.sequence >= next)
                .map(|c| c.text.len())
                .sum();
            serde_json::to_value(Ordered {
                chunks: groups,
                truncated: cursor.truncated,
                dropped_bytes: cursor.dropped_bytes,
                more: next < self.next,
                more_bytes,
            })
        } else {
            serde_json::to_value(parts)
        };
        (
            result.expect("process output contains only text and counters"),
            next,
        )
    }
    pub fn wait_output(&mut self) -> (Streams, bool, bool) {
        let (streams, _, next) = self.output_at(4, false, TICK_LIMIT);
        self.cursors[4].next = next;
        self.cursors[4].truncated = false;
        self.cursors[4].dropped_bytes = 0;
        let drained = next == self.next;
        (
            streams,
            drained,
            drained && self.readers.iter().all(|r| r.file.is_none()),
        )
    }
    fn output_at(&self, index: usize, ordered: bool, budget: usize) -> (Streams, Groups, u64) {
        let cursor = &self.cursors[index];
        let mut parts = [String::new(), String::new()];
        let mut groups: Vec<(&str, String)> = Vec::new();
        let mut next = cursor.next;
        let mut size = 0;
        for chunk in self
            .chunks
            .iter()
            .filter(|chunk| chunk.sequence >= cursor.next)
        {
            if budget == 0 || (size > 0 && size + chunk.text.len() > budget) {
                break;
            }
            if ordered {
                let name = ["stdout", "stderr"][chunk.stream];
                if let Some((_, text)) = groups.last_mut().filter(|(stream, _)| *stream == name) {
                    text.push_str(&chunk.text);
                } else {
                    groups.push((name, chunk.text.clone()));
                }
            } else {
                parts[chunk.stream].push_str(&chunk.text);
            }
            size += chunk.text.len();
            next = chunk.sequence + 1;
        }
        let [stdout, stderr] = parts;
        (
            Streams {
                stdout,
                stderr,
                truncated: cursor.truncated,
            },
            groups,
            next,
        )
    }

    pub fn acknowledge(&mut self, next: u64) {
        self.cursors[3] = Cursor {
            next,
            truncated: false,
            dropped_bytes: 0,
        };
    }
}

type Groups = Vec<(&'static str, String)>;
#[derive(serde::Serialize)]
pub struct Streams {
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_batches_distinguish_buffered_and_evicted_output() {
        let mut process = ProcessIo {
            stdin: None,
            readers: std::array::from_fn(|_| Reader {
                file: None,
                incomplete: Vec::new(),
            }),
            chunks: VecDeque::new(),
            cursors: std::array::from_fn(|_| Cursor::default()),
            next: 0,
            size: 0,
        };
        for i in 0..=LIMIT / 4096 {
            process.push(i % 2, "é".repeat(2048));
        }
        assert_eq!(
            process.mcp_output(true, 1).0["chunks"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let (batch, next) = process.mcp_output(true, 8192);
        assert_eq!(batch["chunks"][0][0], "stderr");
        assert_eq!(batch["chunks"][1][0], "stdout");
        assert_eq!(batch["dropped_bytes"], 4096);
        assert_eq!(batch["more_bytes"], LIMIT - 8192);
        process.acknowledge(next);
        let (batch, _) = process.mcp_output(true, 8192);
        assert_eq!(batch["dropped_bytes"], 0);
        assert_eq!(batch["more_bytes"], LIMIT - 16384);
    }
}
