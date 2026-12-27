// A fixture-sized cache for Aro's name/shape/field hooks. Populate it from
// the actual executable once per session, outside script compilation.
use crate::Result;
use gimli::{AttributeValue, DebuggingInformationEntry, EndianSlice, LittleEndian, UnitOffset};
use object::{Object, ObjectSection};
use std::path::Path;

type Die<'a> = DebuggingInformationEntry<EndianSlice<'a, LittleEndian>>;

fn referenced(die: &Die<'_>) -> Result<UnitOffset> {
    match die.attr_value(gimli::DW_AT_type) {
        Some(AttributeValue::UnitRef(offset)) => Ok(offset),
        _ => Err("expected a CU-local reference".into()),
    }
}

pub struct Types(Vec<(String, String)>);

impl Types {
    pub fn from_fixture(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        let elf = object::File::parse(bytes.as_slice())?;
        let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
            let data = match elf.section_by_name(id.name()) {
                Some(s) => s.data()?,
                None => &[],
            };
            Ok(EndianSlice::new(data, LittleEndian))
        })?;
        let unit = dwarf.unit(dwarf.units().next()?.ok_or("no debug info")?)?;
        let name = |die: &Die<'_>| -> Result<String> {
            let Some(attr) = die.attr_value(gimli::DW_AT_name) else { return Ok(String::new()) };
            Ok(dwarf.attr_string(&unit, attr)?.to_string()?.to_owned())
        };
        let mut entries = unit.entries();
        let record = loop {
            let die = entries.next_dfs()?.ok_or("Port missing from DWARF")?;
            if die.tag() == gimli::DW_TAG_typedef && name(die)? == "Port" {
                break referenced(die)?;
            }
        };
        let mut fields = unit.entries_at_offset(record)?;
        let ty = fields.next_dfs()?.ok_or("missing record")?;
        let depth = ty.depth();
        let size = ty.attr_value(gimli::DW_AT_byte_size).and_then(|n| n.udata_value()).ok_or("size")?;
        let align = ty.attr_value(gimli::DW_AT_alignment).and_then(|n| n.udata_value()).ok_or("align")?;
        let key = record.0;
        let mut table = vec![
            ("name typedef Port".to_string(), key.to_string()),
            (format!("shape {key}"), format!("struct {size} {align} {}", name(ty)?)),
        ];
        while let Some(field) = fields.next_dfs()? {
            if field.depth() <= depth { break; }
            if field.depth() != depth+1 || field.tag() != gimli::DW_TAG_member { continue; }
            let offset = referenced(field)?;
            let base = unit.entry(offset)?;
            if base.tag() != gimli::DW_TAG_base_type { continue; }
            let kind = match name(&base)?.as_str() {
                "unsigned int" => "uint",
                "unsigned char" => "uchar",
                _ => continue,
            };
            let bits = field.attr_value(gimli::DW_AT_bit_size).and_then(|n| n.udata_value()).unwrap_or(0);
            let bit = if bits == 0 {
                8 * field.attr_value(gimli::DW_AT_data_member_location).and_then(|n| n.udata_value()).ok_or("offset")?
            } else {
                field.attr_value(gimli::DW_AT_data_bit_offset).and_then(|n| n.udata_value()).ok_or("bit offset")?
            };
            table.push((format!("shape {}", offset.0), kind.to_string()));
            table.push((format!("field {key} {}", name(field)?), format!("{} {bit} {bits}", offset.0)));
        }
        Ok(Self(table))
    }

    pub fn translate<'a>(&self, src: &str, buf: &'a mut [u8]) -> Result<&'a str> {
        let table: Vec<_> = self.0.iter().map(|(k,v)| Reply {
            key:k.as_ptr(), key_len:k.len(), value:v.as_ptr(), value_len:v.len()
        }).collect();
        // Aro borrows both slices synchronously and clears all state before returning.
        let n = unsafe { aro_translate(src.as_ptr(),src.len(),table.as_ptr(),table.len(),buf.as_mut_ptr(),buf.len()) };
        if n == 0 {return Err("Aro rejected the script".into());}
        Ok(std::str::from_utf8(&buf[..n])?)
    }
}

#[repr(C)]
struct Reply {
    key:*const u8, key_len:usize, value:*const u8, value_len:usize,
}

unsafe extern "C" {
    fn aro_translate(src:*const u8,len:usize,table:*const Reply,count:usize,out:*mut u8,capacity:usize)->usize;
}
