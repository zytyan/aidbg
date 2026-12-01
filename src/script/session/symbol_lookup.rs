use crate::{
    Result, error,
    rpc::{SearchSymbolsRequest, SymbolMatch},
    script::core::Target as Core,
    symbols,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, ops::Range, path::Path, sync::Arc};

pub(super) type LinkedSymbols = (Range<u64>, Arc<[Value]>);

pub(super) enum SymbolLookup<'a> {
    Live(i32, &'a [LinkedSymbols]),
    Core(&'a Core),
}

impl SymbolLookup<'_> {
    pub(super) fn rows(
        &self,
        pattern: &str,
        mode: SymbolMatch,
        module: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Value>> {
        match self {
            Self::Live(pid, linked) => live_rows(
                symbols::search(*pid, pattern, mode, module, limit, &[])?,
                linked,
                pattern,
                mode,
                module,
                limit,
            ),
            Self::Core(core) => Ok(script_symbol_rows(core.symbols(&SearchSymbolsRequest {
                pattern: pattern.into(),
                match_mode: mode as i32,
                limit: Some(limit),
                module: module.map(str::to_owned),
                ..Default::default()
            })?)),
        }
    }

    pub(super) fn unique(&self, qualified: &str) -> Result<Option<Value>> {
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

    pub(super) fn all_named(&self, qualified: &str, limit: u32) -> Result<Vec<Value>> {
        let (module, name) = qualified_name(qualified);
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        for mode in symbols::NAME_MATCH_MODES {
            for row in self.rows(name, mode, module, limit)? {
                let key = (
                    row["address"].as_str().unwrap_or_default().to_owned(),
                    row["module"].as_str().unwrap_or_default().to_owned(),
                    row["name"].as_str().unwrap_or_default().to_owned(),
                );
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
) -> Result<Vec<Value>> {
    let mut rows = script_symbol_rows(serde_json::to_value(report)?);
    let matcher = symbols::Matcher::new(mode, pattern)?;
    let remaining = (limit as usize).saturating_sub(rows.len());
    rows.extend(
        linked
            .iter()
            .flat_map(|(_, group)| group.iter())
            .filter(|row| linked_symbol_matches(row, &matcher, module))
            .take(remaining)
            .cloned(),
    );
    Ok(rows)
}

fn script_symbol_rows(report: Value) -> Vec<Value> {
    report["matches"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| json!({
            "name":item["name"],"demangledName":item["demangled_name"], "kind":item["kind"],
            "address":item["runtime_address"],"size":item["size"],"module":item["module"]["path"]
        }))
        .collect()
}

fn linked_symbol_matches(
    symbol: &Value,
    matcher: &symbols::Matcher<'_>,
    module: Option<&str>,
) -> bool {
    matcher.matches(symbol["name"].as_str().unwrap_or_default())
        && module.is_none_or(|filter| {
            symbol["module"]
                .as_str()
                .is_some_and(|path| symbols::matches_module_path(Path::new(path), filter))
        })
}

fn unique_symbol_row(name: &str, mut rows: impl Iterator<Item = Value>) -> Result<Option<Value>> {
    let first = rows.next();
    if rows.next().is_some() {
        return Err(error(format!(
            "symbol {name:?} is ambiguous. List candidates with await fmt.symbols({{pattern: {name:?}, all: true}}). Use Namespace::function(args), module!symbol, or the candidate address."
        )));
    }
    Ok(first)
}

pub(super) fn qualified_name(name: &str) -> (Option<&str>, &str) {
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
