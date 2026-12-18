// The raw rows are shared with symbolization. Executable lines additionally
// need lexical identity, including distinct template and inline instances.
use super::*;
use aidbg_model::{SourceRange, SourceLine};

pub(super) struct Block {
    id: usize,
    start: u64,
    end: u64,
    function: bool,
    declaration: Option<u64>,
    call: Option<SourceLine>,
}

fn blocks(dwarf:&Dwarf<Reader<'_>>, unit:&Unit<Reader<'_>>, deadline:Instant) -> Result<Vec<Block>> {
    let mut entries = unit.entries();
    let mut result = Vec::new();
    let mut budget = ScanBudget::foreground(deadline);
    while let Some(entry) = entries.next_dfs()? {
        budget.entry()?;
        let tag = entry.tag();
        if !matches!(tag,gimli::DW_TAG_subprogram | gimli::DW_TAG_inlined_subroutine | gimli::DW_TAG_lexical_block) { continue; }
        let number = |attr| entry.attr_value(attr).and_then(|v|v.udata_value());
        let mut ranges = dwarf.die_ranges(unit,entry)?;
        while let Some(r) = ranges.next()? {
            if r.begin >= r.end { continue; }
            budget.entry()?;
            let mut call = None;
            if tag == gimli::DW_TAG_inlined_subroutine
                && let Some(line) = number(gimli::DW_AT_call_line)
                && let Some(program) = &unit.line_program {
                let index = match entry.attr_value(gimli::DW_AT_call_file) {
                    Some(AttributeValue::FileIndex(i)) => Some(i),
                    _ => number(gimli::DW_AT_call_file),
                };
                let header = program.header();
                if let Some(file) = index.and_then(|i|header.file(i)) {
                    let path = super::super::super::line::source_path(dwarf,unit,header,file)?;
                    call = Some(SourceLine {file:path.to_string_lossy().into_owned(),line});
                }
            }
            result.push(Block {id:entry.offset().0,start:r.begin,end:r.end,
                declaration:number(gimli::DW_AT_decl_line),function:tag==gimli::DW_TAG_subprogram,call});
        }
    }
    Ok(result)
}

impl Lines {
    fn range(&self, pc:u64, blocks:&[Block]) -> Option<SourceRange> {
        let seq = self.sequences.iter().find(|s| (s.start..s.end).contains(&pc))?;
        let rows = &seq.rows;
        let idx = rows.partition_point(|r|r.address<=pc).checked_sub(1)?;
        let row = &rows[idx];
        let line = row.line?;
        let location = SourceLine {file:self.files[row.file].to_string_lossy().into_owned(),line};
        let mut start = row.address;
        let mut end = rows.get(idx+1).map_or(seq.end,|r|r.address);
        let mut statement = row.statement;
        // A producer may emit several views at the same address, including
        // an is_stmt row followed by a non-statement row for the same line.
        for prev in rows[..idx].iter().rev() {
            if prev.file!=row.file || prev.line!=row.line {break}
            statement |= prev.statement;
            start = prev.address;
        }
        for next in &rows[idx+1..] {
            if next.file!=row.file || next.line!=row.line { end=next.address; break; }
            end=seq.end;
        }
        let mut function = None;
        let mut body = None;
        let mut inlines = Vec::new();
        for b in blocks {
            if !(b.start..b.end).contains(&pc) {
                if b.call.is_some() && b.start>pc { end=end.min(b.start); }
                continue;
            }
            if b.function {
                function=Some(b.start);
                let first=rows.partition_point(|r|r.address<b.start);
                let last=rows.partition_point(|r|r.address<b.end);
                let code=&rows[first..last];
                body=code.iter().find(|r|r.prologue_end)
                    .or_else(||code.iter().find(|r|r.statement && r.line!=code[0].line))
                    .map(|r|r.address);
            }
            if let Some(call)=&b.call {
                inlines.push((b.start,call.clone()));
                start=start.max(b.start);
                end=end.min(b.end);
            }
        }
        Some(SourceRange {location,start,end,statement,function,body,inlines})
    }
}

impl offline::DwarfImage {
    fn step_tables(&self, dwarf:&Dwarf<Reader<'_>>, unit:&Unit<Reader<'_>>, deadline:Instant)
        -> Result<(Arc<Lines>,Arc<Vec<Block>>)> {
        let id=gimli::UnitOffset(0).to_debug_info_offset(&unit.header).ok_or_else(||error("not a compilation unit"))?;
        let sources=&self.data.sources;
        let lines=match get(&sources.lines,id) {
            Some(v)=>v,
            None=>insert(&sources.lines,id,Lines::load(dwarf,unit)?.ok_or_else(||error("source line table exceeds index limits"))?),
        };
        let scopes=match get(&sources.blocks,id) {
            Some(v)=>v,
            None=>insert(&sources.blocks,id,blocks(dwarf,unit,deadline)?),
        };
        Ok((lines,scopes))
    }

    pub(crate) fn step_range(&self, pc:u64, deadline:Instant) -> Result<Option<SourceRange>> {
        let dwarf=self.data.borrow();
        let ids=self.data.sources.variable_units(&dwarf,pc,deadline)?;
        let mut ids=ids.as_deref().map(<[_]>::iter);
        let mut units=dwarf.units();
        while let Some(header)=match &mut ids {
            Some(ids)=>ids.next().map(|&id|dwarf.unit_header(id)).transpose()?,
            None=>units.next()?,
        } {
            if Instant::now()>=deadline {return Err(error("source lookup deadline reached"))}
            let unit=dwarf.unit(header)?;
            if unit.line_program.is_none() || !covers(&dwarf,&unit,pc)? {continue}
            let (lines,blocks)=self.step_tables(&dwarf,&unit,deadline)?;
            if let Some(range)=lines.range(pc,&blocks) {return Ok(Some(range))}
        }
        Ok(None)
    }

    pub(crate) fn executable_lines(&self, path:&Path, line:u64, deadline:Instant) -> Result<Vec<(u64,u64)>> {
        let dwarf=self.data.borrow();
        let cache=&self.data.sources.file_units;
        let key=path.to_path_buf();
        let cached=cache.lock().unwrap_or_else(|e|e.into_inner()).get(&key).cloned();
        let mut candidates=cached.as_deref().map(|ids|ids.iter());
        let mut matched=Vec::new();
        let mut units=dwarf.units();
        let mut hits=BTreeMap::new();
        let mut best=u64::MAX;
        while let Some(header)=match &mut candidates {
            Some(ids)=>ids.next().map(|&id|dwarf.unit_header(id)).transpose()?,
            None=>units.next()?,
        } {
            if Instant::now()>=deadline {return Err(error("source lookup deadline reached"))}
            let unit=dwarf.unit(header)?;
            let Some(program)=&unit.line_program else {continue};
            let h=program.header();
            let Some(id)=gimli::UnitOffset(0).to_debug_info_offset(&unit.header) else {continue};
            if cached.is_none() {
                if !h.file_names().iter().any(|f|super::super::super::line::source_path(&dwarf,&unit,h,f)
                    .is_ok_and(|p|p.ends_with(path))) {continue}
                matched.push(id);
            }
            let (lines,blocks)=self.step_tables(&dwarf,&unit,deadline)?;
            let matching:Vec<_>=lines.files.iter().map(|f|f.ends_with(path)).collect();
            for seq in &lines.sequences {
                for (i,row) in seq.rows.iter().enumerate() {
                    if i%256==0 && Instant::now()>=deadline {return Err(error("source lookup deadline reached"))}
                    let Some(n)=row.line else {continue};
                    if !row.statement || !matching[row.file] || n<line || n>best {continue}
                    if n<best {best=n; hits.clear()}
                    let mut address=row.address;
                    let block=blocks.iter().rev().find(|b|(b.start..b.end).contains(&address));
                    if let Some(b)=block && b.function && b.start==address {
                        if n!=line && b.declaration.is_some_and(|decl|decl>line) {continue}
                        if let Some(body)=lines.range(address,&blocks).and_then(|s|s.body) {address=body}
                    }
                    let key=(id,block.map(|b|b.id),block.is_none().then_some(address));
                    hits.entry(key).and_modify(|a:&mut u64|*a=(*a).min(address)).or_insert(address);
                }
            }
        }
        if cached.is_none() && matched.len()<=MAX_COVERAGE_UNITS {
            cache.lock().unwrap_or_else(|e|e.into_inner()).put(key,Arc::new(matched),32);
        }
        Ok(hits.into_values().map(|pc|(best,pc)).collect())
    }
}
