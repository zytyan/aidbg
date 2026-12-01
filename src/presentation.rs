//! Text rendering shared by the session transport and the MCP client.
use serde_json::Value;
use std::fmt::Write;

pub const TEXT_BUDGET: usize = 32 * 1024;

pub fn clip(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let end = text.floor_char_boundary(limit);
    text[..end]
        .rsplit_once('\n')
        .map_or(&text[..end], |(lines, _)| lines)
}

pub fn rows(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub fn scalar(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

pub fn readable(value: &Value, management: bool) -> String {
    struct Text(String);
    impl Write for Text {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            let left = (TEXT_BUDGET / 2).saturating_sub(self.0.len());
            self.0.push_str(clip(text, left));
            if text.len() > left {
                Err(std::fmt::Error)
            } else {
                Ok(())
            }
        }
    }
    fn render(value: &Value, management: bool, depth: usize, out: &mut Text) -> std::fmt::Result {
        match value {
            Value::Object(map) => {
                let indent = "  ".repeat(depth);
                for (key, value) in map {
                    if management
                        && (value.is_null()
                            || (value == false
                                && matches!(
                                    key.as_str(),
                                    "truncated"
                                        | "output_dropped"
                                        | "event_queue_full"
                                        | "timedOut"
                                ))
                            || value.as_array().is_some_and(Vec::is_empty)
                            || value.as_object().is_some_and(serde_json::Map::is_empty))
                    {
                        continue;
                    }
                    write!(out, "{indent}{key}:")?;
                    if value.is_object()
                        || value.is_array() && rows(value).iter().any(Value::is_object)
                    {
                        out.write_char('\n')?;
                        render(value, management, depth + 1, out)?;
                    } else {
                        out.write_char(' ')?;
                        render(value, management, depth + 1, out)?;
                        out.write_char('\n')?;
                    }
                }
                if map.is_empty() && !management {
                    out.write_str("{}")?;
                }
            }
            Value::Array(values) if values.iter().any(|v| v.is_object() || v.is_array()) => {
                let indent = "  ".repeat(depth);
                for value in values {
                    writeln!(out, "{indent}-")?;
                    render(value, management, depth + 1, out)?;
                    if !out.0.ends_with('\n') {
                        out.write_char('\n')?;
                    }
                }
            }
            Value::Array(values) => {
                out.write_char('[')?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.write_str(", ")?;
                    }
                    render(value, management, depth + 1, out)?;
                }
                out.write_char(']')?;
            }
            Value::String(text) => out.write_str(text)?,
            _ => out.write_str(&scalar(value))?,
        }
        Ok(())
    }
    let mut text = Text(String::new());
    let clipped = render(value, management, 0, &mut text).is_err();
    let mut text = text.0;
    text.truncate(text.trim_end_matches('\n').len());
    if clipped {
        text.push_str("\n* Output truncated for display.");
    }
    text
}

pub fn snapshot_text(result: &Value) -> String {
    let threads = rows(&result["threads"]);
    if !result["threads"].is_array() {
        return readable(result, true);
    }
    let total = result["threadCount"]
        .as_u64()
        .unwrap_or(threads.len() as u64);
    let mut text = format!(
        "Snapshot ({})\nThreads: {total}",
        scalar(&result["consistency"])
    );
    if result["symbolStatus"] == "deferred" {
        writeln!(text).unwrap();
        write!(
            text,
            "Deferred snapshot ID: {}",
            scalar(&result["snapshotId"])
        )
        .unwrap();
    }
    let mut shown = 0;
    for thread in threads {
        let mut line = readable(thread, true);
        if result["frameLimit"].as_u64() == Some(rows(&thread["frames"]).len() as u64) {
            line.push_str("\n* Frame capture limit reached for this thread.");
        }
        if text.len() + line.len() + 2 > TEXT_BUDGET / 2 {
            if shown == 0 {
                write!(text, "\n{}", clip(&line, TEXT_BUDGET / 3)).unwrap();
                text.push_str("\n* First thread details truncated.");
                shown += 1;
            }
            break;
        }
        write!(text, "\n{line}").unwrap();
        shown += 1;
    }
    let hidden = threads.len() as u64 - shown;
    if hidden > 0 {
        write!(
            text,
            "\n* Display truncated: {hidden} captured threads hidden."
        )
        .unwrap();
    }
    if let Some(omitted) = result["threadsOmitted"].as_u64().filter(|&n| n > 0) {
        write!(text, "\n* Thread capture limit omitted {omitted} threads.").unwrap();
    }
    for key in ["incomplete", "context", "mappings"] {
        if let Some(value) = result.get(key) {
            let section = readable(value, true);
            write!(text, "\n{key}: {}", clip(&section, 2048)).unwrap();
            if section.len() > 2048 {
                text.push_str("\n* Section truncated for display.");
            }
        }
    }
    text
}
