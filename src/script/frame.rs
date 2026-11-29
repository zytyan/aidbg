use crate::{hex, regs, symbols};
use serde::Serialize;
use serde_json::{Value, json};

/// Shared wire representation for live and core session backtraces.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SessionFrame<'a> {
    pub pc: &'a Value,
    pub lookup_pc: String,
    pub sp: Option<String>,
    pub fp: Option<String>,
    pub symbol: &'a Value,
    #[serde(flatten)]
    pub symbols: FrameSymbols<'a>,
    pub file: Value,
    pub line: Value,
    pub unwind_method: &'static str,
    pub inline_frames: Vec<symbols::inspect::InlineFrame>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FrameSymbols<'a> {
    pub symbol_match: &'a Value,
    pub demangled_name: &'a Value,
    pub missing_debug_sections: &'a Value,
}

impl SessionFrame<'_> {
    pub fn from_site<'a>(
        site: &'a Value,
        symbols: FrameSymbols<'a>,
        registers: regs::Registers,
        lookup_pc: u64,
        method: &'static str,
        source: Option<symbols::Line>,
        inline_frames: Vec<symbols::inspect::InlineFrame>,
    ) -> SessionFrame<'a> {
        let (file, line) = source.map_or_else(
            || (site["file"].clone(), site["line"].clone()),
            |source| (json!(source.file), json!(source.line)),
        );
        SessionFrame {
            pc: &site["pc"],
            lookup_pc: hex(lookup_pc),
            sp: registers.get(regs::SP).ok().map(hex),
            fp: registers.get(regs::FP).ok().map(hex),
            symbol: &site["function"],
            symbols,
            file,
            line,
            unwind_method: method,
            inline_frames,
        }
    }
}
