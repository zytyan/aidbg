use super::*;

impl Target {
    pub(crate) fn read_prefix(&self, address: u64, output: &mut [u8]) -> Result<usize> {
        match self.read_at(address, output) {
            Ok(()) => Ok(output.len()),
            Err(error) => match error.downcast_ref::<MissingMemory>() {
                Some(missing) => Ok((missing.0 - address) as usize),
                None => Err(error),
            },
        }
    }

    fn search_regions(&self, readable_only: bool) -> Vec<SearchRegion> {
        self.segments
            .iter()
            .filter(|segment| !readable_only || segment.flags & 4 != 0)
            .map(|segment| SearchRegion {
                start: segment.start,
                end: segment.end,
                readable_end: segment.start + segment.size,
                executable: segment.executable,
            })
            .collect()
    }

    pub fn search_pattern(
        &self,
        pattern: &[u8],
        start: u64,
        end: u64,
        read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<Vec<VAddr>> {
        if pattern.is_empty() || pattern.len() > 65_536 || end < start {
            return Err(error("invalid memory search range or pattern"));
        }
        let result = scan_pattern(
            &self.search_regions(true),
            pattern,
            start..end,
            u64::MAX,
            1,
            65_536,
            read,
        )?;
        if result.next_address.is_some() {
            return Err(error("memory search produced too many matches"));
        }
        Ok(result.matches)
    }

    pub fn search_memory(&self, request: &crate::rpc::SearchMemoryRequest) -> Result<Xref> {
        let mut report = search(
            request,
            self.architecture,
            &self.search_regions(false),
            self.warnings.clone(),
            |address, data| {
                self.read_at(address, data).map_err(|error| {
                    if let Some(missing) = error.downcast_ref::<MissingMemory>() {
                        self.missing_memory(missing.0).into()
                    } else {
                        error
                    }
                })
            },
        )?;
        if request.instruction_references {
            annotate_references(&mut report, |address| self.reference_site(address));
        }
        Ok(report)
    }
}

struct SearchRegion {
    start: u64,
    end: u64,
    readable_end: u64,
    executable: bool,
}

pub fn search_live(pid: i32, request: &crate::rpc::SearchMemoryRequest) -> Result<Xref> {
    use std::os::fd::AsRawFd;

    let directory = File::open(format!("/proc/{pid}"))?;
    let root = std::path::PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    if crate::procfs::Status::read(&root)?.field("Tgid") != Some(&pid.to_string()) {
        return Err(error("pass the process ID (thread-group leader)"));
    }
    let memory = File::open(root.join("mem"))?;
    let architecture = crate::machine(&root)?;
    let regions = live_regions(&root)?;
    let mut report = search(
        request, architecture, &regions, Vec::new(),
        |address, data| { memory.read_exact_at(data,address)?; Ok(()) },
    )?;
    if request.instruction_references {
        annotate_references(&mut report, |address| {
            let location = crate::symbols::resolve(pid, address, &[]).ok()?;
            Some(location.reference_site())
        });
    }
    report.pid = Some(pid);
    Ok(report)
}

fn live_regions(root:&std::path::Path)->Result<Vec<SearchRegion>> {
    let unsafe_ranges = crate::coredump::unsafe_ranges(root);
    let regions = crate::modules::map_entries(root)?
        .into_iter()
        .map(|(backing, map)| {
            let readable = !unsafe_ranges.contains(&map.start)
                && map.perms.starts_with('r')
                && !matches!(
                    backing.path.as_slice(),
                    b"[vvar]" | b"[vvar_vclock]" | b"[vsyscall]"
                );
            SearchRegion {
                start: map.start,
                end: map.end,
                readable_end: if readable { map.end } else { map.start },
                executable: readable && map.executable(),
            }
        })
        .collect::<Vec<_>>();
    Ok(regions)
}

pub fn live_pattern(root:&std::path::Path,pattern:&[u8],start:u64,end:u64,
    read:impl FnMut(u64,&mut [u8])->Result<()>) -> Result<Vec<VAddr>> {
    if pattern.is_empty() || pattern.len()>65536 || end<start {
        return Err(error("invalid memory search range or pattern"));
    }
    let result=scan_pattern(&live_regions(root)?,pattern,start..end,u64::MAX,1,65536,read)?;
    if result.next_address.is_some(){return Err(error("memory search produced too many matches"))}
    Ok(result.matches)
}

fn search(
    request: &crate::rpc::SearchMemoryRequest,
    architecture: &str,
    regions: &[SearchRegion],
    mut warnings: Vec<aidbg_model::DiagnosticInfo>,
    read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<Xref> {
    if request.instruction_references {
        return instruction_references(request, architecture, regions, warnings, read);
    }
    if request.resume_from.is_some() {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "resume_from requires instruction_references",
            None,
        )
        .into());
    }
    let pointer_bytes = request.pointer_value.map(u64::to_le_bytes);
    let pattern = pointer_bytes
        .as_ref()
        .map_or(request.pattern.as_slice(), |bytes| bytes.as_slice());
    let start = request.start.unwrap_or(0);
    let end = request.end.unwrap_or(u64::MAX);
    let limit = request.limit.unwrap_or(64) as usize;
    let budget = u64::from(request.max_scan_bytes.unwrap_or(16 * 1024 * 1024));
    let alignment =
        u64::from(
            request
                .alignment
                .unwrap_or(if pointer_bytes.is_some() { 8 } else { 1 }),
        );
    if start >= end
        || pattern.is_empty()
        || pattern.len() > 256
        || !(1..=256).contains(&limit)
        || !(1..=256 * 1024 * 1024).contains(&budget)
        || !alignment.is_power_of_two()
        || alignment > 4096
        || (pointer_bytes.is_some() && !request.pattern.is_empty())
    {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "Invalid memory search range, pattern or budget",
            None,
        )
        .into());
    }
    let missing_bytes: u64 = regions
        .iter()
        .map(|segment| {
            end.min(segment.end)
                .saturating_sub(start.max(segment.readable_end))
        })
        .sum();
    let ScanResult {
        matches,
        scanned,
        next_address,
    } = scan_pattern(regions, pattern, start..end, budget, alignment, limit, read)?;
    if missing_bytes > 0 {
        warnings.push(aidbg_model::DiagnosticInfo::new(
            "SEARCH_COVERAGE_GAPS",
            format!("{missing_bytes} mapped bytes in the requested interval were not captured"),
            None,
        ));
    }
    if next_address.is_some() {
        warnings.push(aidbg_model::DiagnosticInfo::new(
            "SEARCH_TRUNCATED",
            "Search stopped at its result or byte limit",
            Some("Continue at next_address with the same pattern."),
        ));
    }
    Ok(Xref {
        pid: None,
        matches: matches.into_iter().map(Reference::Pointer).collect(),
        scanned_bytes: JsInt::try_from(i64::try_from(scanned)?)?,
        uncaptured_bytes: Some(JsInt::try_from(i64::try_from(missing_bytes)?)?),
        next_address: next_address.map(VAddr),
        kind: if pointer_bytes.is_some() {
            "pointer_value"
        } else {
            "byte_pattern"
        }
        .into(),
        warnings,
    })
}

struct ScanResult {
    matches: Vec<VAddr>,
    scanned: u64,
    next_address: Option<u64>,
}

fn scan_pattern(
    regions: &[SearchRegion],
    pattern: &[u8],
    range: std::ops::Range<u64>,
    budget: u64,
    alignment: u64,
    limit: usize,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<ScanResult> {
    let mut scanned = 0;
    if pattern.is_empty() || budget < pattern.len() as u64 {
        return Err(crate::error("scan budget is smaller than pattern"));
    }
    let finder = memchr::memmem::Finder::new(pattern);
    let mut matches = Vec::new();
    let mut next_address = None;
    let mut previous_end = None;
    let mut window = Vec::with_capacity(64 * 1024 + pattern.len());
    'segments: for segment in regions {
        let mut address = range.start.max(segment.start);
        let stop = range.end.min(segment.readable_end);
        if address >= stop {
            continue;
        }
        if previous_end != Some(address) {
            window.clear();
        }
        while address < stop {
            if scanned == budget {
                next_address = Some(address - window.len() as u64);
                break 'segments;
            }
            let prefix = window.len();
            let base = address - prefix as u64;
            let count = (stop - address).min(budget - scanned).min(64 * 1024) as usize;
            window.resize(prefix + count, 0);
            read(address, &mut window[prefix..])?;
            let mut offset = 0;
            while let Some(found) = finder.find(&window[offset..]) {
                offset += found;
                let at = base + offset as u64;
                if at.is_multiple_of(alignment) {
                    if matches.len() == limit {
                        next_address = Some(at);
                        scanned += count as u64;
                        break 'segments;
                    }
                    matches.push(VAddr(at));
                }
                offset += 1;
            }
            scanned += count as u64;
            address += count as u64;
            let keep = window.len().min(pattern.len() - 1);
            let from = window.len() - keep;
            window.copy_within(from.., 0);
            window.truncate(keep);
        }
        previous_end = Some(stop);
    }
    Ok(ScanResult {
        matches,
        scanned,
        next_address,
    })
}

fn annotate_references(
    report: &mut Xref,
    mut resolve: impl FnMut(u64) -> Option<(Option<String>, Option<crate::symbols::Line>)>,
) {
    for row in &mut report.matches {
        if let Reference::Code {
            instruction,
            function,
            source_line,
            ..
        } = row
            && let Some(site) = resolve(instruction.0)
        {
            *function = site.0;
            let number = |n: u64| JsInt::try_from(i64::try_from(n).ok()?).ok();
            *source_line = site
                .1
                .map(|l| crate::script::session::target::api::XrefLine {
                    file: l.file.to_string_lossy().into_owned(),
                    line: l.line.and_then(number),
                    column: l.column.and_then(number),
                    source: l.source,
                });
        }
    }
}
fn instruction_references(
    request: &crate::rpc::SearchMemoryRequest,
    architecture: &str,
    regions: &[SearchRegion],
    mut warnings: Vec<aidbg_model::DiagnosticInfo>,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
) -> Result<Xref> {
    let limit = request.limit.unwrap_or(64) as usize;
    let range = request.start.zip(request.end).zip(request.pointer_value);
    let Some(((start, end), address)) = range.filter(|((start, end), _)| {
        end.checked_sub(*start).is_some_and(|length| {
            (1..=u64::from(request.max_scan_bytes.unwrap_or(65_536).min(65_536))).contains(&length)
        })
    }) else {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput, "INVALID_ARGUMENT", "Instruction xref requires an address and a bounded start/end interval of at most 64 KiB", None).into());
    };
    if !(1..=256).contains(&limit)
        || request.alignment.is_some()
        || !request.pattern.is_empty()
        || (architecture == "aarch64" && (!start.is_multiple_of(4) || !end.is_multiple_of(4)))
        || !regions
            .iter()
            .any(|segment| segment.executable && segment.start <= start && end <= segment.end)
    {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "Instruction xref requires one executable mapping and aligned instruction boundaries",
            None,
        )
        .into());
    }
    let mut code = vec![0; (end - start) as usize];
    read(start, &mut code)?;
    let resume_from = request.resume_from.unwrap_or(start);
    if !(start..end).contains(&resume_from)
        || (architecture == "aarch64" && !resume_from.is_multiple_of(4))
    {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "resume_from must be an instruction address within start/end",
            None,
        )
        .into());
    }
    let report =
        crate::disassembly::references(architecture, start, &code, address, resume_from, limit)?;
    if report.decoded_end < end && report.next_address.is_none() {
        warnings.push(aidbg_model::DiagnosticInfo::new(
            "INSTRUCTION_DECODE_STOPPED",
            format!(
                "Instruction decoding stopped at {}",
                hex(report.decoded_end)
            ),
            None,
        ));
    }
    if report.skipped_words > 0 {
        warnings.push(aidbg_model::DiagnosticInfo::new(
            "INSTRUCTION_DECODE_GAPS",
            format!(
                "Skipped {} undecodable AArch64 instruction words",
                report.skipped_words
            ),
            None,
        ));
    }
    if report.next_address.is_some() {
        warnings.push(aidbg_model::DiagnosticInfo::new(
            "SEARCH_TRUNCATED",
            "Instruction xref reached its result limit",
            Some("Keep start/end and pass next_address as resume_from."),
        ));
    }
    let matches = report
        .matches
        .into_iter()
        .map(|r| {
            Ok(Reference::Code {
                instruction: VAddr::parse_hex_or_dec(&r.instruction)?,
                kind: r.kind.into(),
                mnemonic: r.mnemonic,
                function: None,
                source_line: None,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Xref {
        pid: None,
        matches,
        kind: "instruction_reference".into(),
        scanned_bytes: JsInt::try_from(i64::try_from(report.decoded_end - start)?)?,
        uncaptured_bytes: None,
        next_address: report.next_address.map(VAddr),
        warnings,
    })
}

use crate::script::session::target::api::{Reference, Xref};
use aidbg_model::{JsInt, VAddr};
