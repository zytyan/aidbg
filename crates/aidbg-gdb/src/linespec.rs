// Parse the location without touching the inferior. Bind relative lines,
// registers and convenience variables only when this command executes.
use crate::*;
use aidbg_model::{SourceLine,VAddr};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum LocationSpec<'a> {
    Current,
    Address(&'a str),
    Function(&'a str),
    Line(Option<&'a str>,u64),
    Relative(i64),
}

impl<'a> ParseArg<'a> for LocationSpec<'a> {
    fn parse(c:&mut Cursor<'a>)->Result<Self>{Self::read(c.take_rest())}
}

impl<'a> LocationSpec<'a> {
    /// Only the explicit file:line form is shared with script breakpoints.
    /// Bare digits are still symbol names in scripts, and :: belongs to C++.
    pub fn file_line(text:&'a str)->Result<Option<(&'a str,u64)>> {
        let Some((file,n))=text.rsplit_once(':') else {return Ok(None)};
        if file.ends_with(':') || n.is_empty() || !n.bytes().all(|b|b.is_ascii_digit()) {
            return Ok(None)
        }
        let line=n.parse().map_err(|_|syntax("line number out of range"))?;
        if line==0 || file.is_empty() {return Err(syntax("expected file:positive-line"))}
        Ok(Some((file,line)))
    }

    pub(crate) fn read(text:&'a str)->Result<Self>{
        let text=text.trim();
        if text.is_empty() || text=="." {return Ok(Self::Current)}
        if let Some(expr)=text.strip_prefix('*') {
            if expr.trim().is_empty() {return Err(syntax("expected address after *"))}
            return Ok(Self::Address(expr.trim()))
        }
        if text.starts_with(['+','-']) {
            return Ok(Self::Relative(match text {
                "+"=>5,"-"=>-15,_=>text.parse().map_err(|_|syntax("expected a relative line number"))?,
            }))
        }
        if let Some((file,line))=Self::file_line(text)? {return Ok(Self::Line(Some(file),line))}
        if text.bytes().all(|b|b.is_ascii_digit()) {
            let line=text.parse().map_err(|_|syntax("line number out of range"))?;
            if line==0 {return Err(syntax("expected [file:]positive-line or *address"))}
            return Ok(Self::Line(None,line))
        }
        if text.starts_with(['$','&']) || text.starts_with("0x") {return Ok(Self::Address(text))}
        Ok(Self::Function(text))
    }

    pub(crate) fn source(self,h:&mut dyn GdbHost)->Result<Option<SourceLine>> {
        if let Self::Line(Some(file),line)=self {return Ok(Some(SourceLine{file:file.into(),line}))}
        if !matches!(self,Self::Line(..)|Self::Relative(_)) {return Ok(None)}
        let mut source = match selected_source(h)? {
            Some(source) => source,
            // A newly launched process often starts in the dynamic loader.
            None => h.view()?.resolve_symbol("main").ok()
                .map(|main| h.source(main)).transpose()?.flatten()
                .ok_or_else(||syntax("No current source file. Use file:line or *address"))?,
        };
        source.line=match self {
            Self::Line(_,line)=>line,
            Self::Relative(delta)=>source.line.checked_add_signed(delta).filter(|n|*n>0)
                .ok_or_else(||syntax("relative line outside source file"))?,
            _=>unreachable!(),
        };
        Ok(Some(source))
    }

    pub(crate) fn resolve(self,h:&mut dyn GdbHost)->Result<Vec<VAddr>> {
        if let Some(source)=self.source(h)? {
            let sites=h.view()?.line_locations(&source.file,source.line)?;
            if sites.is_empty(){return Err(Error::Backend(format!("No compiled code for {}:{}",source.file,source.line)))}
            return Ok(sites)
        }
        let pc=match self {
            Self::Current=>h.frame(h.selected_frame())?.lookup_pc,
            Self::Address(expr)=>h.resolve_address(expr).or_else(|_|h.eval_expr(expr)?.int_value.map(VAddr)
                .ok_or_else(||syntax("expected an address expression")))?,
            Self::Function(name)=>{
                let pc=h.resolve_address(name)?;
                h.view()?.source_range(pc)?.filter(|r|r.function==Some(pc.0))
                    .and_then(|r|r.body).map(VAddr).unwrap_or(pc)
            }
            _=>unreachable!(),
        };
        Ok(vec![pc])
    }
}

// A logical stop on an inline call and the first statement inside the
// inline function can have exactly the same instruction address.
pub(crate) fn selected_source(h: &mut dyn GdbHost) -> Result<Option<SourceLine>> {
    let frame = h.frame(h.selected_frame())?;
    match (frame.file, frame.line) {
        (Some(file), Some(line)) => Ok(Some(SourceLine { file, line: line.get() as u64 })),
        _ => h.source(frame.lookup_pc),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_file_line_leaves_symbols_alone() {
        for s in ["42","0x2a","ns::method","ns::42","lib.so!foo","main.c:var"] {
            assert_eq!(LocationSpec::file_line(s).unwrap(),None);
        }
        for s in ["a.c:0",":12","f:18446744073709551616"] {
            assert!(LocationSpec::file_line(s).is_err());
        }
        assert_eq!(LocationSpec::file_line("dir:a/test file.cc:42").unwrap(),Some(("dir:a/test file.cc",42)));
    }
}
