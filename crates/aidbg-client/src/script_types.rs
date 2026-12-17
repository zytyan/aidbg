pub use aidbg_protocol::script_types::*;
pub const QUICK_START: &str = include_str!("../../../docs/quick-start-summary.md");
const GUIDE: &str = include_str!("../../../docs/quick-start.md");
const CORE_WORKFLOW: &str = include_str!("../../../docs/core-workflow.md");
include!(concat!(env!("OUT_DIR"), "/mcp_help.rs"));

fn topics() -> impl Iterator<Item = (&'static str, &'static str)> {
    HELP.iter().map(|&(key, title, _)| (key, title)).chain([
        ("guide", "Worked examples"),
        ("core_dump", "Inspect a core without symbols and load BTF"),
        ("all", "Complete TypeScript declarations and module APIs"),
    ])
}

pub fn sections() -> Vec<&'static str> {
    topics().map(|(key, _)| key).collect()
}

pub fn section_index() -> String {
    let mut entries = vec!["- `docs({})` — Quick Start".to_owned()];
    for (key, title) in topics() {
        entries.push(format!("- `docs({{section: {key:?}}})` — {title}"));
    }
    format!("## More documentation\n\n{}", entries.join("\n"))
}

pub fn section(name: &str) -> Option<String> {
    if name == "guide" {
        return Some(format!("{}\n\n{}", GUIDE.trim_end(), section_index()));
    }
    if name == "core_dump" {
        return Some(CORE_WORKFLOW.into());
    }
    let (_, title, body) = HELP.iter().find(|(key, _, _)| *key == name)?;
    Some(format!("{title}\n\n```ts\n{body}\n```"))
}
