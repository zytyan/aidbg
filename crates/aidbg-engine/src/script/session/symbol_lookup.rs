use super::target::api::SymbolInfo;
use crate::{
    Result, error,
    rpc::{SearchSymbolsRequest, SymbolMatch},
    script::core::Target as Core,
    symbols,
};
use std::{collections::BTreeSet, ops::Range, path::Path, sync::Arc};

pub type LinkedSymbols = (Range<u64>, Arc<[SymbolInfo]>);

pub enum SymbolLookup<'a> {
    Live(i32, &'a [LinkedSymbols]),
    Core(&'a Core),
}

impl SymbolLookup<'_> {
    pub fn rows(
        &self,
        pattern: &str,
        mode: SymbolMatch,
        module: Option<&str>,
        limit: u32,
    ) -> Result<Vec<SymbolInfo>> {
        match self {
            Self::Live(pid, linked) => live_rows(
                symbols::search(*pid, pattern, mode, module, limit, &[])?,
                linked,
                pattern,
                mode,
                module,
                limit,
            ),
            Self::Core(core) => core.symbols(&SearchSymbolsRequest {
                pattern: pattern.into(),
                match_mode: mode as i32,
                limit: Some(limit),
                module: module.map(str::to_owned),
                ..Default::default()
            }),
        }
    }

    pub fn unique(&self, qualified: &str) -> Result<Option<SymbolInfo>> {
        let (module, name) = qualified_name(qualified);
        // A module-qualified lookup can prepare every name match in a single image scan.
        // Unqualified queries check exact names before demangling unrelated images.
        let mut prepared = match (self, module) {
            (Self::Live(pid, _), Some(module)) => {
                Some(symbols::search_name(*pid, name, Some(module), 2)?.into_iter())
            }
            _ => None,
        };
        for mode in symbols::NAME_MATCH_MODES {
            let rows = match (self, prepared.as_mut().and_then(Iterator::next)) {
                (Self::Live(_, linked), Some(report)) => {
                    live_rows(report, linked, name, mode, module, 2)?
                }
                _ => self.rows(name, mode, module, 2)?,
            };
            if let Some(row) = unique_symbol_row(qualified, rows.into_iter())? {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub fn all_named(&self, qualified: &str, limit: u32) -> Result<Vec<SymbolInfo>> {
        let (module, name) = qualified_name(qualified);
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        for mode in symbols::NAME_MATCH_MODES {
            for row in self.rows(name, mode, module, limit)? {
                let key = (row.address, row.module.clone(), row.name.clone());
                if seen.insert(key) {
                    rows.push(row);
                    if rows.len() == limit as usize {
                        return Ok(rows);
                    }
                }
            }
        }
        Ok(rows)
    }
}

fn live_rows(
    report: symbols::Search,
    linked: &[LinkedSymbols],
    pattern: &str,
    mode: SymbolMatch,
    module: Option<&str>,
    limit: u32,
) -> Result<Vec<SymbolInfo>> {
    let mut rows = report.into_rows()?;
    let matcher = symbols::Matcher::new(mode, pattern)?;
    let remaining = (limit as usize).saturating_sub(rows.len());
    rows.extend(
        linked
            .iter()
            .flat_map(|(_, group)| group.iter())
            .filter(|row| {
                matcher.accepts_kind(row.kind.as_deref().unwrap_or(""))
                    && linked_symbol_matches(row, &matcher, module)
            })
            .take(remaining)
            .cloned(),
    );
    Ok(rows)
}

fn linked_symbol_matches(
    symbol: &SymbolInfo,
    matcher: &symbols::Matcher<'_>,
    module: Option<&str>,
) -> bool {
    matcher.matches(&symbol.name)
        && module.is_none_or(|filter| {
            symbol
                .module
                .as_deref()
                .is_some_and(|path| symbols::matches_module_path(Path::new(path), filter))
        })
}

fn unique_symbol_row(
    name: &str,
    mut rows: impl Iterator<Item = SymbolInfo>,
) -> Result<Option<SymbolInfo>> {
    let first = rows.next();
    if rows.next().is_some() {
        return Err(error(format!(
            "symbol {name:?} is ambiguous. List candidates with await fmt.symbols({{pattern: {name:?}, all: true}}). Use Namespace::function(args), module!symbol, or the candidate address."
        )));
    }
    Ok(first)
}

pub fn qualified_name(name: &str) -> (Option<&str>, &str) {
    // A C++ operator! or operator!= can be part of an unqualified query.
    match name.split_once('!') {
        Some((module, symbol))
            if !module.is_empty() && !symbol.is_empty() && !module.ends_with("operator") =>
        {
            (Some(module), symbol)
        }
        _ => (None, name),
    }
}
