use aidbg_model::{Frame, VarValue};
pub(crate) fn variables(row: &Frame, args: bool) -> String {
    let (label, groups) = if args {
        ("Arguments:", [&row.parameters, &row.unavailable_parameters])
    } else {
        ("Locals:", [&row.locals, &row.unavailable_locals])
    };
    let mut lines = vec![label.to_owned()];
    for (name, v) in groups.into_iter().flatten().flatten() {
        let value = if matches!(v.value, VarValue::Unavailable) {
            format!("<{}>", v.availability.as_deref().unwrap_or("unavailable"))
        } else {
            v.value.to_string()
        };
        lines.push(format!(
            "  {name}: {} = {value}",
            v.r#type.as_deref().unwrap_or("?")
        ));
    }
    lines.join("\n")
}
pub(crate) fn frame(row: &Frame, index: usize, full: bool) -> String {
    let name = row
        .demangled_name
        .as_deref()
        .or(row.symbol.as_deref())
        .unwrap_or("??");
    let mut s = format!("#{index} {} {name}", row.pc);
    if !full && let Some(params) = &row.parameters {
        let args = params
            .iter()
            .map(|(name, v)| format!("{name}={}", v.value))
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str(&format!("({args})"));
    }
    if let Some(file) = &row.file {
        s.push_str(&format!(
            " at {file}:{}",
            row.line.map(|n| n.get()).unwrap_or_default()
        ));
    }
    if full {
        s.push_str(&format!(
            "\n{}\n{}",
            variables(row, true),
            variables(row, false)
        ));
    }
    s
}
pub(crate) fn backtrace(rows: &[Frame], tid: i32, full: bool, n: Option<isize>) -> String {
    let mut lines = vec![format!("Thread {tid}")];
    let skip = n
        .filter(|v| *v < 0)
        .map_or(0, |v| rows.len().saturating_sub(v.unsigned_abs()));
    for (i, row) in rows.iter().enumerate().skip(skip) {
        for inline in &row.inline_frames {
            let mut label = format!("    [inline] {}", inline.symbol);
            if let Some(file) = &inline.call_file {
                label.push_str(&format!(
                    " at {file}:{}",
                    inline.call_line.map(|n| n.get()).unwrap_or_default()
                ));
            }
            lines.push(label);
        }
        lines.push(frame(row, i, full));
    }
    lines.join("\n")
}
