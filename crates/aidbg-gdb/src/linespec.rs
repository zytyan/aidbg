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
        let (file,n)=text.rsplit_once(':').map_or((None,text),|(f,n)|(Some(f),n));
        if !n.is_empty() && n.bytes().all(|b|b.is_ascii_digit()) {
            let line=n.parse().map_err(|_|syntax("line number out of range"))?;
            if line==0 || file==Some("") {return Err(syntax("expected [file:]positive-line or *address"))}
            return Ok(Self::Line(file,line))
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
