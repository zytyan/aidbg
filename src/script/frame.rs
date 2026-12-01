use crate::{hex, regs, symbols};
use serde::Serialize;
use serde_json::{Map, Value};

/// Shared wire representation for live and core session backtraces.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SessionFrame {
    pub pc: String,
    pub lookup_pc: String,
    pub sp: Option<String>,
    pub fp: Option<String>,
    pub symbol: Option<String>,
    pub symbol_match: Value,
    pub demangled_name: Option<String>,
    pub missing_debug_sections: Value,
    pub file: Option<String>,
    pub line: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<Value>,
    #[serde(flatten)]
    pub variables: Map<String, Value>,
    pub unwind_method: &'static str,
    pub inline_frames: Vec<symbols::inspect::InlineFrame>,
}

pub(super) struct FrameSymbols<'a> {
    pub symbol_match: &'a Value,
    pub demangled_name: &'a Value,
    pub missing_debug_sections: &'a Value,
}

impl SessionFrame {
    pub fn from_site<'a>(
        pc: String,
        site: &'a Value,
        symbols: FrameSymbols<'a>,
        registers: regs::Registers,
        lookup_pc: u64,
        method: &'static str,
        source: Option<symbols::Line>,
        inline_frames: Vec<symbols::inspect::InlineFrame>,
    ) -> Self {
        let (file, line) = source.map_or_else(
            || {
                (
                    site["file"].as_str().map(str::to_owned),
                    site["line"].as_u64(),
                )
            },
            |source| {
                (
                    Some(source.file.to_string_lossy().into_owned()),
                    source.line,
                )
            },
        );
        SessionFrame {
            pc,
            lookup_pc: hex(lookup_pc),
            sp: registers.get(regs::SP).ok().map(hex),
            fp: registers.get(regs::FP).ok().map(hex),
            symbol: site["function"].as_str().map(str::to_owned),
            symbol_match: symbols.symbol_match.clone(),
            demangled_name: symbols.demangled_name.as_str().map(str::to_owned),
            missing_debug_sections: symbols.missing_debug_sections.clone(),
            module: None,
            variables: Map::new(),
            file,
            line,
            unwind_method: method,
            inline_frames,
        }
    }
}
