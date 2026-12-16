pub use aidbg_protocol::script_types::*;
pub const QUICK_START: &str = include_str!("../../../docs/quick-start-summary.md");
const GUIDE: &str = include_str!("../../../docs/quick-start.md");
const CORE_WORKFLOW: &str = include_str!("../../../docs/core-workflow.md");
include!(concat!(env!("OUT_DIR"), "/mcp_help.rs"));

pub fn section_index() -> String {
    let mut entries = HELP
        .iter()
        .map(|(name, title, _)| format!("- `{name}` — {title}"))
        .collect::<Vec<_>>();
    entries.push("- `guide` — Full Quick Start and worked examples".into());
    entries.push("- `core_dump` — Inspect a core without symbols and load BTF".into());
    entries.push("- `all` — Complete TypeScript declarations and module APIs".into());
    format!(
        "## More documentation\n\n{}\n\nCall docs({{section: \"...\"}}).",
        entries.join("\n")
    )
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
