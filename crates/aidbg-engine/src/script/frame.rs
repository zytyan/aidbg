use crate::{Result, regs, symbols};
use aidbg_model::{Frame, JsInt, VAddr};
fn number(v: u64) -> Result<JsInt> {
    Ok(JsInt::try_from(i64::try_from(v)?)?)
}

#[derive(Default)]
pub struct FrameValues {
    pub locals: aidbg_model::Variables,
    pub parameters: aidbg_model::Variables,
    pub unavailable_locals: aidbg_model::Variables,
    pub unavailable_parameters: aidbg_model::Variables,
}
impl FrameValues {
    pub(crate) fn apply(self, row: &mut Frame) {
        row.locals = Some(self.locals);
        row.parameters = Some(self.parameters);
        row.unavailable_locals = Some(self.unavailable_locals);
        row.unavailable_parameters = Some(self.unavailable_parameters);
    }
    pub(crate) fn visible(self) -> Vec<aidbg_model::Variable> {
        self.locals
            .into_values()
            .chain(self.parameters.into_values())
            .collect()
    }
}
#[derive(Clone, Debug)]
pub struct FrameSymbols {
    pub symbol_match: Option<aidbg_model::SymbolMatch>,
    pub demangled_name: Option<String>,
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub missing_debug_sections: Option<Vec<&'static str>>,
}
pub(super) fn from_site(
    pc: VAddr,
    site: FrameSymbols,
    registers: regs::Registers,
    lookup_pc: u64,
    method: &'static str,
    source: Option<symbols::Line>,
    inline_frames: Vec<symbols::inspect::InlineFrame>,
) -> Result<Frame> {
    let (file, line) = source.map_or_else(
        || (site.file, site.line),
        |source| {
            (
                Some(source.file.to_string_lossy().into_owned()),
                source.line,
            )
        },
    );
    Ok(Frame {
        pc,
        lookup_pc: VAddr(lookup_pc),
        sp: registers.get(regs::SP).ok().map(VAddr),
        fp: registers.get(regs::FP).ok().map(VAddr),
        symbol: site.function,
        symbol_match: site.symbol_match,
        demangled_name: site.demangled_name,
        missing_debug_sections: site
            .missing_debug_sections
            .map(|v| v.into_iter().map(str::to_owned).collect()),
        module: None,
        offset: None,
        locals: None,
        parameters: None,
        unavailable_locals: None,
        unavailable_parameters: None,
        file,
        line: line.map(number).transpose()?,
        unwind_method: Some(method.into()),
        inline_frames: inline_frames
            .into_iter()
            .map(|row| {
                Ok(aidbg_model::InlineFrame {
                    symbol: row.symbol,
                    call_file: row.call_file.map(|p| p.to_string_lossy().into_owned()),
                    call_line: row.call_line.map(number).transpose()?,
                })
            })
            .collect::<Result<_>>()?,
    })
}
