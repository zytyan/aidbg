const CHUNK_BYTES: usize = 14 * 1024;
pub(super) fn emit_chunks(text: &str, mut write: impl FnMut(String)) {
    let mut remaining = text.strip_suffix('\n').unwrap_or(text);
    while remaining.len() > CHUNK_BYTES {
        let boundary = remaining.floor_char_boundary(CHUNK_BYTES);
        if let Some(line) = remaining.as_bytes()[..=boundary]
            .iter()
            .rposition(|&byte| byte == b'\n')
        {
            write(remaining[..line].to_owned());
            remaining = &remaining[line + 1..];
        } else {
            write(format!("{}\n* Output truncated for display.", &remaining[..boundary]));
            remaining = remaining
                .find('\n')
                .map_or("", |line| &remaining[line + 1..]);
            if remaining.is_empty() {
                return;
            }
        }
    }
    write(remaining.to_owned());
}
