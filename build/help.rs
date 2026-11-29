use std::{collections::BTreeMap, env, fs, io, path::PathBuf};

pub fn generate() -> io::Result<()> {
    let path = "docs/debugger.d.ts";
    println!("cargo:rerun-if-changed={path}");
    let source = fs::read_to_string(path)?;
    let mut sections = BTreeMap::<&str, (&str, String)>::new();
    let mut active = None;
    for line in source.lines() {
        if let Some(marker) = line.strip_prefix("// mcp help: ") {
            let (key, description) = marker.split_once(" | ").unwrap_or((marker, ""));
            let entry = sections.entry(key).or_default();
            if !description.is_empty() {
                assert!(entry.0.is_empty(), "duplicate MCP help title for {key}");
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
        assert!(
            !title.is_empty() && !body.trim().is_empty(),
            "missing help for {key}"
        );
        generated.push_str(&format!("({key:?}, {title:?}, {:?}),\n", body.trim()));
    }
    generated.push_str("];");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("mcp_help.rs"),
        generated,
    )
}
