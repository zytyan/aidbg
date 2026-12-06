use super::*;
pub(super) fn runtime_error(heading: &str, value: &OutputFrame) -> String {
    let mut text = format!(
        "{heading}:\n{}",
        value
            .message
            .as_deref()
            .or(value.error.as_deref())
            .unwrap_or("Unknown error")
    );
    if let (Some(file), Some(line), Some(excerpt)) = (
        value.file.as_deref(),
        value.line,
        value.source_line.as_deref(),
    ) {
        write!(text, "\n{file}:{line}").unwrap();
        if let Some(column) = value.column {
            write!(text, ":{column}").unwrap();
            append_source_excerpt(&mut text, excerpt, column, 1);
        } else {
            write!(text, "\n  {excerpt}").unwrap();
        }
    }
    if let Some(stack) = value.stack.as_deref().filter(|s| !s.is_empty()) {
        write!(text, "\n{stack}").unwrap();
    }
    text
}

pub(super) fn append_source_excerpt(text: &mut String, excerpt: &str, column: u64, width: u64) {
    let mut remaining = column.saturating_sub(1);
    let mut prefix = String::new();
    for ch in excerpt.chars() {
        if remaining == 0 {
            break;
        }
        remaining = remaining.saturating_sub(ch.len_utf16() as u64);
        prefix.push(if ch == '\t' { '\t' } else { ' ' });
    }
    let available = excerpt.chars().count().saturating_sub(prefix.len());
    let width = width.min(available as u64).max(1) as usize;
    write!(text, "\n  {excerpt}\n  {prefix}{}", "^".repeat(width)).unwrap();
}

pub(super) fn diagnostics(script: Option<u64>, rows: &[Value]) -> String {
    let mut text = script
        .map(|id| format!("Script #{id}: compilation failed"))
        .unwrap_or_else(|| "Compilation failed".into());
    let mut seen = HashSet::new();
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_by_key(|row| (row["file"].as_str(), row["range"]["start"].as_u64()));
    for row in ordered {
        let file = row["file"].as_str().unwrap_or("script.ts");
        let file = file.strip_prefix("/aidbg/").unwrap_or(file);
        let message = row["message"].as_str().unwrap_or("Unknown diagnostic");
        let code = row["code"].as_str().unwrap_or_default();
        let code_prefix =
            if row["source"] == "typescript" && code.bytes().all(|n| n.is_ascii_digit()) {
                "TS"
            } else {
                ""
            };
        let severity = row["severity"].as_str().unwrap_or("error");
        let range = &row["range"];
        let location = range["line"].as_u64().zip(range["column"].as_u64());
        if !seen.insert((file, location, code, message)) {
            continue;
        }
        let location_text = location
            .map(|(line, col)| format!(":{line}:{col}"))
            .unwrap_or_default();
        write!(
            text,
            "\n{file}{location_text}: {severity} {code_prefix}{code}: {message}"
        )
        .unwrap();
        if let Some((end_line, end_col)) =
            range["end_line"].as_u64().zip(range["end_column"].as_u64())
        {
            write!(text, " [end {end_line}:{end_col}]").unwrap();
        }
        if let Some(excerpt) = row["source_line"].as_str() {
            write!(text, "\n  {}", clip(excerpt, 240)).unwrap();
        }
    }
    text
}

pub(super) fn elf_page(result: &Value) -> String {
    let view = result["view"].as_str().unwrap_or_default();
    let fields: &[&str] = match view {
        "segments" => &[
            "index",
            "type",
            "permissions",
            "virtual_address",
            "runtime_address",
            "file_offset",
            "file_size",
            "memory_size",
            "alignment",
        ],
        "sections" => &[
            "index",
            "name",
            "type",
            "flags",
            "virtual_address",
            "runtime_address",
            "file_offset",
            "size",
            "alignment",
            "file_state",
        ],
        "notes" => &[
            "index",
            "file_offset",
            "owner",
            "type",
            "description_size",
            "decode_state",
        ],
        "address" => &["segment_index", "file_offset", "state"],
        _ => return readable(result, true),
    };
    let items = rows(&result["items"]);
    let total = result["total"].as_u64().unwrap_or_default();
    let offset = result["offset"].as_u64().unwrap_or_default();
    let mut text = format!("ELF {view} ({total} matching rows)");
    for key in ["path", "virtual_address", "runtime_address", "note_scan"] {
        if let Some(value) = result[key].as_str() {
            write!(text, "\n{key}: {value}").unwrap();
        }
    }
    if let Some(base) = result["instance"]["base"].as_str() {
        write!(
            text,
            "\ninstance: {base}, load bias {}",
            scalar(&result["instance"]["load_bias"])
        )
        .unwrap();
    }
    for issue in rows(&result["diagnostics"]) {
        write!(
            text,
            "\n* {}: {}",
            scalar(&issue["code"]),
            scalar(&issue["message"])
        )
        .unwrap();
    }
    if items.is_empty() {
        return text;
    }
    let fields = fields
        .iter()
        .filter(|&&field| items.iter().any(|item| item.get(field).is_some()))
        .copied()
        .collect::<Vec<_>>();
    write!(text, "\n{}", fields.join("  ").to_uppercase()).unwrap();
    let mut shown = 0;
    for item in items {
        let line = fields
            .iter()
            .map(|&field| match &item[field] {
                Value::Null => "-".into(),
                Value::String(value) => value.escape_debug().to_string(),
                value => scalar(value),
            })
            .collect::<Vec<_>>()
            .join("  ");
        if text.len() + line.len() + 1 > TEXT_BUDGET / 2 {
            break;
        }
        write!(text, "\n{line}").unwrap();
        shown += 1;
    }
    let next = offset + shown;
    if next < total {
        write!(text, "\nNext offset: {next}").unwrap();
    }
    text
}

pub(super) fn table(result: &Value, tool: &str) -> String {
    let rows = if tool == "ps" {
        rows(&result["items"])
    } else {
        rows(&result["syscalls"])
    };
    if rows.is_empty() {
        return if tool == "ps" {
            "No matching processes."
        } else {
            "No matching syscalls."
        }
        .into();
    }
    let preferred = if tool == "ps" {
        &["pid", "ppid", "tid", "name", "threads", "argv0", "args"][..]
    } else {
        &["id", "name", "parameters"][..]
    };
    let fields: Vec<_> = preferred
        .iter()
        .copied()
        .filter(|field| rows.iter().any(|row| row.get(field).is_some()))
        .collect();
    if fields.is_empty()
        || rows.iter().any(|row| {
            row.as_object()
                .is_none_or(|map| map.keys().any(|k| !fields.contains(&k.as_str())))
        })
    {
        return readable(result, true);
    }
    let mut text = fields.join("  ").to_uppercase();
    for (index, row) in rows.iter().enumerate() {
        let cells: Vec<_> = fields
            .iter()
            .map(|field| {
                let value = &row[field];
                if value.is_null() {
                    return String::from("-");
                }
                if *field == "argv0" {
                    return value.to_string();
                }
                if *field == "args" {
                    return value
                        .as_array()
                        .map(|args| {
                            args.iter()
                                .map(Value::to_string)
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_else(|| scalar(value));
                }
                readable(value, false)
            })
            .collect();
        let line = cells.join("  ");
        if text.len() + line.len() + 1 > TEXT_BUDGET / 2 {
            let next = result["offset"].as_u64().unwrap_or_default() + index as u64;
            if index == 0 {
                write!(
                    text,
                    "\n{}\n* Row truncated for display.",
                    clip(&line, 2048)
                )
                .unwrap();
            }
            write!(
                text,
                "\n* Output truncated: {} more rows.",
                result["total"]
                    .as_u64()
                    .map(|total| total.saturating_sub(next + u64::from(index == 0)))
                    .unwrap_or((rows.len() - index - usize::from(index == 0)) as u64)
            )
            .unwrap();
            if tool == "ps" {
                write!(
                    text,
                    "\nMore results at offset {}.",
                    next + u64::from(index == 0)
                )
                .unwrap();
            }
            return text;
        }
        write!(text, "\n{line}").unwrap();
    }
    if let Some(next) = result["next_offset"].as_u64() {
        write!(text, "\nMore results at offset {next}.").unwrap();
    }
    text
}
