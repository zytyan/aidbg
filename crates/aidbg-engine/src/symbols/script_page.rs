use super::api::SymbolInfo;
use super::*;
use object::ObjectSymbolTable;
use serde::{Deserialize, Serialize};

const PAGE_ITEMS: usize = 256;
const PAGE_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub struct Cursor {
    pub module: usize,
    pub instance: usize,
    #[serde(default)]
    table: usize,
    pub entry: usize,
}

impl Cursor {
    pub fn next_module(&mut self) {
        self.module += 1;
        self.instance = 0;
        self.entry = 0;
        self.table = 0;
    }

    pub fn next_instance(&mut self) {
        self.instance += 1;
        self.entry = 0;
        self.table = 0;
    }
}

pub(crate) fn read<'data, R: object::ReadRef<'data>>(
    object: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    module: &Path,
    cursor: &mut Cursor,
    address: impl Fn(u64) -> Option<u64>,
) -> Option<Vec<SymbolInfo>> {
    // ELF indices start at 1. Keep the same order as symbol_entries
    // without walking all the preceding pages again on every request.
    let tables = [
        object.symbol_table(),
        object.dynamic_symbol_table(),
        debug.and_then(|(_, file)| file.symbol_table()),
    ];
    let mut rows = Vec::new();
    for _ in 0..PAGE_ENTRIES {
        let Some(table) = tables.get(cursor.table) else {
            cursor.next_instance();
            return (!rows.is_empty()).then_some(rows);
        };
        let index = object::SymbolIndex(cursor.entry.saturating_add(1));
        let Some(symbol) = table.as_ref().and_then(|t| t.symbol_by_index(index).ok()) else {
            cursor.table += 1;
            cursor.entry = 0;
            continue;
        };
        cursor.entry += 1;
        if !has_elf_address(&symbol) {
            continue;
        }
        let (Ok(name), Some(address)) = (symbol.name(), address(symbol.address())) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        rows.push(
            SymbolInfo::new(
                name.to_owned(),
                aidbg_model::VAddr(address),
                symbol.size(),
                module.to_string_lossy().into_owned(),
                Some(format!("{:?}", symbol.kind()).to_ascii_lowercase()),
                None,
            )
            .ok()?,
        );
        if rows.len() == PAGE_ITEMS {
            break;
        }
    }
    Some(rows)
}

pub(crate) fn live(pid: i32, mut cursor: Cursor) -> Result<(Vec<SymbolInfo>, Option<Cursor>)> {
    let process = Process::open(pid)?;
    while let Some(module) = process.modules.get(cursor.module) {
        let Ok(bytes) = image::Image::open(&process.root, module, process.exe.as_ref()) else {
            cursor.next_module();
            continue;
        };
        let Ok(image) = bytes.parse() else {
            cursor.next_module();
            continue;
        };
        if !modules::is_executable_module(&image) {
            cursor.next_module();
            continue;
        }
        let layout = Layout::new(&image, module)?;
        let Some(&instance) = layout.instances.get(cursor.instance) else {
            cursor.next_module();
            continue;
        };
        let debug = bytes.debug(&process.root, module, &image);
        if let Some(rows) = read(
            &image,
            debug.as_deref().and_then(DebugFile::parsed).as_ref(),
            &module.path(),
            &mut cursor,
            |address| layout.runtime(instance, address, module, &process.anonymous),
        ) {
            return Ok((rows, Some(cursor)));
        }
    }
    Ok((Vec::new(), None))
}
