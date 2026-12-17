use crate::{Result, error};
use serde::Serialize;
use std::{collections::BTreeMap, sync::LazyLock};

#[derive(Clone, Copy)]
struct Position {
    generated: u64,
    line: u64,
    column: u64,
}

pub struct SourceMap {
    lines: Vec<Vec<Position>>,
    identity: bool,
    source: String,
    pub request_id: Option<u64>,
}

impl SourceMap {
    pub fn parse(map: &str, source: String, request_id: Option<u64>) -> Result<Self> {
        let map: serde_json::Value = serde_json::from_str(map)?;
        let mappings = map["mappings"]
            .as_str()
            .ok_or_else(|| error("missing source map mappings"))?;
        let (mut file_index, mut line, mut column) = (0i64, 0i64, 0i64);
        let mut lines = Vec::new();
        for generated_line in mappings.split(';') {
            let mut generated = 0i64;
            let mut positions = Vec::new();
            for segment in generated_line.split(',').filter(|s| !s.is_empty()) {
                let mut segment = segment.bytes();
                generated += vlq(&mut segment)?;
                if segment.len() == 0 {
                    continue;
                }
                file_index += vlq(&mut segment)?;
                line += vlq(&mut segment)?;
                column += vlq(&mut segment)?;
                if file_index == 0 && generated >= 0 && line >= 0 && column >= 0 {
                    positions.push(Position {
                        generated: generated as u64,
                        line: line as u64 + 1,
                        column: column as u64 + 1,
                    });
                }
            }
            lines.push(positions);
        }
        Ok(Self {
            lines,
            identity: map["x_aidbg_identity"] == true,
            source,
            request_id,
        })
    }

    pub fn source_line(&self, line: u64) -> Option<&str> {
        source_line(&self.source, line)
    }

    fn original(&self, line: u64, column: Option<u64>) -> Option<(u64, u64)> {
        // The injected console binding occupies one generated line.
        if self.identity {
            let original = line.checked_sub(1)?;
            return (original > 0).then_some((original, column.unwrap_or(1)));
        }
        let positions = self
            .lines
            .get(usize::try_from(line.checked_sub(2)?).ok()?)?;
        let index = column.map_or(0, |column| {
            positions
                .partition_point(|position| position.generated < column)
                .saturating_sub(1)
        });
        let position = positions.get(index)?;
        Some((position.line, position.column))
    }
}

fn vlq(input: &mut std::str::Bytes<'_>) -> Result<i64> {
    let mut bits = 0u64;
    for shift in (0..60).step_by(5) {
        let digit = match input.next() {
            Some(byte) => byte,
            None => return Err(error("truncated source map segment")),
        };
        let digit = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(error("invalid source map digit")),
        };
        bits |= u64::from(digit & 31) << shift;
        if digit & 32 == 0 {
            let value = (bits >> 1) as i64;
            if value > i32::MAX as i64 {
                return Err(error("source map delta overflow"));
            }
            return Ok(if bits & 1 != 0 { -value } else { value });
        }
    }
    Err(error("source map segment overflow"))
}

#[derive(Serialize)]
pub struct Location {
    pub file: String,
    pub line: u64,
    pub column: Option<u64>,
}

static FRAME: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"script-(\d+)\.js:(\d+)(?::(\d+))?").unwrap());

pub fn site(stack:&str, maps:&BTreeMap<u64,SourceMap>) -> Option<(u64,u64)> {
    let frame=FRAME.captures(stack)?;
    let id=frame[1].parse().ok()?;
    let line=frame[2].parse().ok()?;
    let column=frame.get(3).and_then(|c|c.as_str().parse().ok());
    Some((id,maps.get(&id)?.original(line,column)?.0))
}

pub fn origin(stack: &str, active: impl Fn(u64) -> bool) -> Option<u64> {
    let mut nearest = None;
    for frame in FRAME.captures_iter(stack) {
        let Ok(id) = frame[1].parse() else { continue };
        if active(id) {
            return Some(id);
        }
        nearest = nearest.or(Some(id));
    }
    nearest
}

pub fn remap(
    stack: &str,
    maps: &BTreeMap<u64, SourceMap>,
) -> (String, Option<u64>, Option<Location>) {
    let mut script = None;
    let mut location = None;
    let mapped = FRAME
        .replace_all(stack, |captures: &regex::Captures<'_>| {
            let id = captures[1].parse::<u64>().unwrap_or_default();
            let line = captures[2].parse::<u64>().unwrap_or_default();
            let column = captures
                .get(3)
                .and_then(|column| column.as_str().parse().ok());
            let (line, column) = maps
                .get(&id)
                .and_then(|map| map.original(line, column))
                .map_or((line.saturating_sub(1).max(1), column), |(line, column)| {
                    (line, Some(column))
                });
            let file = format!("script-{id}.ts");
            if script.is_none() {
                script = Some(id);
                location = Some(Location {
                    file: file.clone(),
                    line,
                    column,
                });
            }
            column.map_or_else(
                || format!("{file}:{line}"),
                |col| format!("{file}:{line}:{col}"),
            )
        })
        .into_owned();
    (mapped, script, location)
}
pub fn source_line(source: &str, line: u64) -> Option<&str> {
    let mut remaining = line.checked_sub(1)?;
    let mut start = 0;
    for (end, separator) in source.match_indices(['\r', '\n', '\u{2028}', '\u{2029}']) {
        if end < start {
            continue; // The LF in a CRLF pair was already consumed.
        }
        if remaining == 0 {
            return Some(&source[start..end]);
        }
        remaining -= 1;
        start = end + separator.len();
        if separator == "\r" && source.as_bytes().get(start) == Some(&b'\n') {
            start += 1;
        }
    }
    (remaining == 0).then(|| &source[start..])
}
