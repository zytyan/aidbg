use std::{collections::BTreeMap, env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let path = "../../docs/debugger.d.ts";
    println!("cargo:rerun-if-changed={path}");
    let source = fs::read_to_string(path)?;
    let mut sections = BTreeMap::<&str, (&str, String)>::new();
    let mut active = None;
    for line in source.lines() {
        if let Some(marker) = line.strip_prefix("// mcp help: ") {
            let (key, description) = marker.split_once(" | ").unwrap_or((marker, ""));
            let entry = sections.entry(key).or_default();
            if !description.is_empty() {
                if !entry.0.is_empty() {
                    return Err(io::Error::other(format!(
                        "duplicate MCP help title for {key}"
                    )));
                }
                entry.0 = description;
            }
            active = Some(key);
        } else if let Some(key) = active {
            let body = &mut sections.get_mut(key).unwrap().1;
            body.push_str(line);
            body.push('\n');
        }
    }
    let mut generated = String::from("pub const HELP: &[(&str, &str, &str)] = &[\n");
    for (key, (title, body)) in sections {
        if title.is_empty() || body.trim().is_empty() {
            return Err(io::Error::other(format!("missing help for {key}")));
        }
        generated.push_str(&format!("({key:?}, {title:?}, {:?}),\n", body.trim()));
    }
    generated.push_str("];");
    let path =
        PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("missing OUT_DIR"))?)
            .join("mcp_help.rs");
    if fs::read_to_string(&path).is_ok_and(|old| old == generated) {
        return Ok(());
    }
    fs::write(path, generated)
}
