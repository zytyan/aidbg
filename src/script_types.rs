pub const DEBUGGER_DECLARATIONS: &str = include_str!("../docs/debugger.d.ts");
pub const NODE_DECLARATIONS: &str = include_str!("script/session/node.d.ts");

/// The aidbg module and globals available at the start of a script session.
pub fn declarations() -> String {
    let api = DEBUGGER_DECLARATIONS.replace("export declare ", "export ");
    format!(
        r#"declare module "aidbg" {{
{api}
}}
interface AidbgGlobals {{}}
declare const dbg: import("aidbg").Debugger;
declare const m: import("aidbg").TypeSystem;
declare const $: AidbgGlobals & import("aidbg").GlobalScope;
declare const console: import("aidbg").Console;
declare const fmt: import("aidbg").Format;
declare const setTimeout: typeof import("aidbg").setTimeout;
declare const clearTimeout: typeof import("aidbg").clearTimeout;
declare const queueMicrotask: typeof import("aidbg").queueMicrotask;
declare const sleep: typeof import("aidbg").sleep;
declare const AbortController: typeof import("aidbg").AbortController;
type AbortSignal = import("aidbg").AbortSignal;
"#
    )
}

pub const QUICK_START: &str = include_str!("../docs/quick-start-summary.md");
const GUIDE: &str = include_str!("../docs/quick-start.md");
const CORE_WORKFLOW: &str = include_str!("../docs/core-workflow.md");
include!(concat!(env!("OUT_DIR"), "/mcp_help.rs"));

pub fn section_index() -> String {
    let mut entries = HELP
        .iter()
        .map(|(name, title, _)| format!("- `{name}` — {title}"))
        .collect::<Vec<_>>();
    entries.push("- `guide` — Full Quick Start and worked examples".into());
    entries.push("- `core` — Inspect a core without symbols and load BTF".into());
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
    if name == "core" {
        return Some(CORE_WORKFLOW.into());
    }
    let (_, title, body) = HELP.iter().find(|(key, _, _)| *key == name)?;
    Some(format!("{title}\n\n```ts\n{body}\n```"))
}

/// Return a one-based source line using TypeScript line terminators.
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
