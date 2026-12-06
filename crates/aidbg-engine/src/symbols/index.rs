//! In-memory indexes in ELF link-address space, shared across load instances.
use super::{Matcher, Source, Symbol, has_elf_address, symbol_entries};
use object::{ObjectSymbol, SymbolFlags, SymbolKind};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock, Weak},
};

const MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_ALIAS_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Default)]
pub(crate) struct Identity(Arc<()>);

struct Key(Weak<()>, Option<Weak<()>>);

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
            && match (&self.1, &other.1) {
                (Some(left), Some(right)) => left.ptr_eq(right),
                (None, None) => true,
                _ => false,
            }
    }
}

pub(crate) fn get<'data, R: object::ReadRef<'data>>(
    identity: &Identity,
    debug_identity: Option<&Identity>,
    image: &object::File<'data, R>,
    debug: Option<&object::File<'data, R>>,
) -> Option<Arc<Index>> {
    type Cache = super::image::Cache<Key, Option<Arc<Index>>>;
    static CACHE: Mutex<Cache> = Mutex::new(Cache::new());
    let key = Key(
        Arc::downgrade(&identity.0),
        debug_identity
            .filter(|_| debug.is_some())
            .map(|id| Arc::downgrade(&id.0)),
    );
    let lock = || CACHE.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(index) = lock().get(&key, |_| true) {
        return index;
    }
    // Building can visit the whole symbol table. Keep it outside the cache lock.
    let built = Index::build(image, debug);
    let bytes = built.as_ref().map_or(0, |index| index.bytes);
    let mut cache = lock();
    cache.retain(|k| k.0.strong_count() != 0 && k.1.as_ref().is_none_or(|v| v.strong_count() != 0));
    if let Some(index) = cache.get(&key, |_| true) {
        return index;
    }
    let index = built.map(Arc::new);
    cache.insert(key, index.clone(), bytes);
    index
}

struct Row {
    name: Box<str>,
    address: u64,
    size: u64,
    kind: SymbolKind,
    flags: SymbolFlags<object::SectionIndex, object::SymbolIndex>,
    table: &'static str,
    external: bool,
}

impl Row {
    fn symbol(&self, debug_path: Option<&str>) -> Symbol {
        super::symbol_record(
            &self.name,
            self.address,
            self.size,
            self.kind,
            self.flags,
            Source {
                table: self.table,
                debug_file: debug_path.filter(|_| self.external).map(str::to_owned),
            },
        )
    }

    fn end(&self) -> u64 {
        self.address.saturating_add(self.size.max(1) - 1)
    }
}

type Aliases = Vec<(String, usize)>;

#[derive(Default)]
struct CppNames {
    signatures: Aliases,
    names: Aliases,
}

impl CppNames {
    fn build(rows: &[Row], budget: usize) -> Option<Self> {
        let mut index = Self::default();
        let mut bytes = 0;
        let mut add = |aliases: &mut Aliases, name: String, row| {
            // Include spare vector capacity in the bound.
            bytes += name.capacity() + 2 * size_of::<(String, usize)>();
            if bytes > budget {
                return None;
            }
            aliases.push((name, row));
            Some(())
        };
        for (id, row) in rows.iter().enumerate() {
            let names = crate::cpp_names::LookupNames::parse(&row.name);
            if let Some(display) = names
                .display
                .filter(|name| Some(name) != names.signature.as_ref())
            {
                add(&mut index.signatures, display, id)?;
            }
            if let Some(signature) = names.signature {
                add(&mut index.signatures, signature, id)?;
            }
            if let Some(qualified) = names.qualified {
                if let Some((_, tail)) = qualified.rsplit_once("::")
                    && !tail.is_empty()
                {
                    add(&mut index.names, tail.to_owned(), id)?;
                }
                add(&mut index.names, qualified, id)?;
            }
        }
        index.signatures.sort_unstable();
        index.names.sort_unstable();
        Some(index)
    }
}

pub(crate) struct Index {
    // Preserve enumeration order for tie-breaking and limited search results.
    rows: Vec<Row>,
    names: OnceLock<Vec<usize>>,
    cpp: OnceLock<Option<CppNames>>,
    addresses: OnceLock<Addresses>,
    alias_budget: usize,
    bytes: usize,
}

impl Index {
    fn build<'data, R: object::ReadRef<'data>>(
        image: &object::File<'data, R>,
        debug: Option<&object::File<'data, R>>,
    ) -> Option<Self> {
        let mut rows = Vec::new();
        let mut names_bytes = 0;
        for (sym, table, external) in symbol_entries(image, debug) {
            let Ok(name) = sym.name() else { continue };
            if name.is_empty() || !has_elf_address(&sym) {
                continue;
            }
            names_bytes += name.len();
            if names_bytes + (rows.len() + 1) * size_of::<Row>() > MAX_ENTRY_BYTES {
                return None;
            }
            rows.push(Row {
                name: name.into(),
                address: sym.address(),
                size: sym.size(),
                kind: sym.kind(),
                flags: sym.flags(),
                table,
                external,
            });
        }
        let alias_budget = (rows.len() * 192).clamp(16 * 1024, MAX_ALIAS_BYTES);
        // Reserve space for both lazy orderings and the address range tree.
        let bytes = names_bytes
            + rows.capacity() * size_of::<Row>()
            + rows.len() * 2 * size_of::<usize>()
            + rows.len().next_power_of_two() * 2 * size_of::<[u64; 2]>()
            + alias_budget;
        Some(Self {
            rows,
            names: OnceLock::new(),
            cpp: OnceLock::new(),
            addresses: OnceLock::new(),
            alias_budget,
            bytes,
        })
    }

    pub(super) fn search(
        &self,
        matcher: &Matcher<'_>,
        debug_path: Option<&str>,
        limit: usize,
    ) -> (BTreeMap<(u64, String, u8), Symbol>, bool) {
        let mut results = BTreeMap::new();
        let mut truncated = false;
        let mut visit = |id| {
            let row: &Row = &self.rows[id];
            let symbol = row.symbol(debug_path);
            if !matcher.accepts_kind(&symbol.kind) {
                return;
            }
            truncated |= super::insert_symbol(&mut results, row.address, symbol, limit);
        };
        match matcher {
            Matcher::Exact(name) => {
                let ids = self.names.get_or_init(|| {
                    let mut ids: Vec<_> = (0..self.rows.len()).collect();
                    ids.sort_unstable_by_key(|&id| (&self.rows[id].name, id));
                    ids
                });
                let first = ids.partition_point(|&id| self.rows[id].name.as_ref() < *name);
                for &id in &ids[first..] {
                    if self.rows[id].name.as_ref() != *name {
                        break;
                    }
                    visit(id);
                }
            }
            Matcher::CppSignature(name) | Matcher::CppName(name)
                if let Some(cpp) = self
                    .cpp
                    .get_or_init(|| CppNames::build(&self.rows, self.alias_budget)) =>
            {
                let entries = if matches!(matcher, Matcher::CppSignature(_)) {
                    &cpp.signatures
                } else {
                    &cpp.names
                };
                let first = entries.partition_point(|(key, _)| key.as_str() < *name);
                for (key, id) in &entries[first..] {
                    if key != name {
                        break;
                    }
                    visit(*id);
                }
            }
            _ => {
                for (id, row) in self.rows.iter().enumerate() {
                    if matcher.matches(&row.name) {
                        visit(id);
                    }
                }
            }
        }
        (results, truncated)
    }

    pub(super) fn address(
        &self,
        link: u64,
        text_only: bool,
        section_start: Option<u64>,
        debug_path: Option<&str>,
    ) -> Option<(Symbol, bool, u64)> {
        let (row, nearest) = self.at(link, text_only, section_start)?;
        Some((row.symbol(debug_path), nearest, link - row.address))
    }

    pub(super) fn address_details(
        &self,
        link: u64,
        text_only: bool,
        section_start: Option<u64>,
    ) -> Option<(&str, SymbolKind, u64, bool, u64)> {
        let (row, nearest) = self.at(link, text_only, section_start)?;
        Some((&row.name, row.kind, row.size, nearest, link - row.address))
    }

    fn at(&self, link: u64, text_only: bool, section_start: Option<u64>) -> Option<(&Row, bool)> {
        self.addresses
            .get_or_init(|| Addresses::new(&self.rows))
            .find(&self.rows, link, text_only, section_start)
    }
}

struct Addresses {
    order: Vec<usize>,
    ends: Vec<[u64; 2]>,
}

impl Addresses {
    fn new(rows: &[Row]) -> Self {
        let mut order: Vec<_> = (0..rows.len()).collect();
        // Rightmost wins by start address, then earliest by table order.
        order.sort_unstable_by_key(|&id| (rows[id].address, std::cmp::Reverse(id)));
        let leaves = rows.len().next_power_of_two();
        let mut ends = vec![[0; 2]; 2 * leaves];
        for (position, &id) in order.iter().enumerate() {
            let row = &rows[id];
            ends[leaves + position] = [
                row.end(),
                if row.kind == SymbolKind::Text {
                    row.end()
                } else {
                    0
                },
            ];
        }
        for node in (1..leaves).rev() {
            let left = ends[node * 2];
            let right = ends[node * 2 + 1];
            ends[node] = [left[0].max(right[0]), left[1].max(right[1])];
        }
        Self { order, ends }
    }

    fn find<'a>(
        &self,
        rows: &'a [Row],
        pc: u64,
        text_only: bool,
        section_start: Option<u64>,
    ) -> Option<(&'a Row, bool)> {
        let upper = self.order.partition_point(|&id| rows[id].address <= pc);
        if let Some(position) = self.covering(rows, pc, text_only, upper, 1, 0..self.ends.len() / 2)
        {
            return Some((&rows[self.order[position]], false));
        }
        let start = section_start?;
        self.order[..upper]
            .iter()
            .rev()
            .map(|&id| &rows[id])
            .take_while(|row| row.address >= start)
            .find(|row| {
                row.kind == SymbolKind::Text
                    || (!text_only && matches!(row.kind, SymbolKind::Data | SymbolKind::Tls))
            })
            .map(|row| (row, true))
    }

    fn covering(
        &self,
        rows: &[Row],
        pc: u64,
        text_only: bool,
        upper: usize,
        node: usize,
        range: std::ops::Range<usize>,
    ) -> Option<usize> {
        if range.start >= upper || self.ends[node][usize::from(text_only)] < pc {
            return None;
        }
        if range.len() == 1 {
            let id = self.order[range.start];
            return (!text_only || rows[id].kind == SymbolKind::Text).then_some(range.start);
        }
        let mid = range.start + range.len() / 2;
        self.covering(rows, pc, text_only, upper, node * 2 + 1, mid..range.end)
            .or_else(|| self.covering(rows, pc, text_only, upper, node * 2, range.start..mid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_match_the_original_search_order() {
        use SymbolKind::{Data, Label, Text};

        let rows: Vec<_> = [
            (5, 1, Text),
            (7, 40, Text),
            (10, 15, Data),
            (12, 3, Text),
            (12, 2, Text),
            (21, 0, Label),
            (40, 0, Text),
            (55, 4, Data),
            (u64::MAX - 1, 3, Text),
        ]
        .into_iter()
        .enumerate()
        .map(|(id, (address, size, kind))| Row {
            name: id.to_string().into(),
            address,
            size,
            kind,
            flags: SymbolFlags::None,
            table: ".symtab",
            external: false,
        })
        .collect();
        let index = Addresses::new(&rows);
        for pc in (0..65).chain([u64::MAX - 1, u64::MAX]) {
            for text_only in [false, true] {
                for section_start in [None, Some(0), Some(27)] {
                    let expected = rows
                        .iter()
                        .filter_map(|row| {
                            let offset = pc.checked_sub(row.address)?;
                            let nearest = offset >= row.size.max(1);
                            if (text_only && row.kind != Text)
                                || (nearest
                                    && !(matches!(row.kind, Text | Data | SymbolKind::Tls)
                                        && section_start.is_some_and(|start| row.address >= start)))
                            {
                                return None;
                            }
                            Some((row, nearest, offset))
                        })
                        .min_by_key(|(_, nearest, offset)| (*nearest, *offset))
                        .map(|(row, nearest, _)| (row.name.as_ref(), nearest));
                    let actual = index
                        .find(&rows, pc, text_only, section_start)
                        .map(|(row, nearest)| (row.name.as_ref(), nearest));
                    assert_eq!(
                        actual, expected,
                        "pc={pc}, text_only={text_only}, section={section_start:?}"
                    );
                }
            }
        }
    }
}
