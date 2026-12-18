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
        }
        write!(text, "\n  {excerpt}").unwrap();
    }
    if let Some(stack) = value.stack.as_deref().filter(|s| !s.is_empty()) {
        write!(text, "\n{stack}").unwrap();
    }
    text
}

pub(super) fn diagnostics(script: Option<u64>, rows: &[Value], prompt:&str) -> String {
    let mut text = script
        .map(|id| format!("Script #{id}: compilation failed"))
        .unwrap_or_else(|| "Compilation failed".into());
    write!(text, ". {prompt}").unwrap();
    let mut seen = HashSet::new();
    let mut excerpts = HashSet::new();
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
        if let Some(excerpt) = row["source_line"].as_str()
            && excerpts.insert((file, location.map(|(line,_)|line), excerpt)) {
            write!(text, "\n  {}", clip(excerpt, 240)).unwrap();
        }
    }
    text
}
