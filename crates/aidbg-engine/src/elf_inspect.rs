use crate::script::session::target::elf_report::{self as report, ElfReport, Item, Page};
use crate::{Diagnostic, Result, elf_file::ElfFile, error, hex, modules, rpc::ElfInfoRequest};
use object::{
    elf,
    endian::Endianness,
    read::{
        ReadRef,
        elf::{FileHeader, ProgramHeader, SectionHeader},
    },
};
use std::{
    collections::BTreeMap,
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
};

const MAX_HEADERS: u32 = 262_144;
const MAX_NAME: usize = 512;
const MAX_SECTION_NAME_BYTES: u64 = 8 * 1024 * 1024;
const MAX_NOTES: usize = 65_536;
const DEFAULT_PAGE: usize = 32;
const MAX_PAGE: usize = 128;

pub(crate) struct Program {
    pub kind: elf::ProgramType,
    pub flags: elf::ProgramFlags,
    pub address: u64,
    pub offset: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub align: u64,
}

impl Program {
    pub fn load_segment(&self) -> modules::LoadSegment {
        modules::LoadSegment {
            address: self.address,
            memory_size: self.memory_size,
            offset: self.offset,
            file_size: self.file_size,
            executable: self.flags.contains(elf::PF_X),
        }
    }

    fn item(&self, index: usize, instance: Option<modules::Instance>) -> report::Segment {
        let permissions: String = [(elf::PF_R, 'R'), (elf::PF_W, 'W'), (elf::PF_X, 'X')]
            .into_iter()
            .map(|(flag, letter)| {
                if self.flags.contains(flag) {
                    letter
                } else {
                    '-'
                }
            })
            .collect();
        let mut item = report::Segment {
            runtime_address: None,
            index: index as u32,
            r#type: format!("{:?}", self.kind),
            type_id: self.kind.0,
            permissions,
            flags: hex(u64::from(self.flags.0)),
            virtual_address: hex(self.address),
            file_offset: hex(self.offset),
            file_size: hex(self.file_size),
            memory_size: hex(self.memory_size),
            alignment: hex(self.align),
        };
        if self.kind == elf::PT_LOAD
            && let Some(instance) = instance
        {
            item.runtime_address = instance.relocate(self.address).map(hex);
        }
        item
    }
}

struct Section {
    index: usize,
    kind: elf::SectionType,
    flags: u64,
    name: Option<String>,
    address: u64,
    offset: u64,
    size: u64,
    align: u64,
    file_state: &'static str,
}

impl Section {
    fn item(&self, instance: Option<modules::Instance>) -> report::Section {
        let mut item = report::Section {
            runtime_address: None,
            index: self.index as u32,
            name: self.name.clone(),
            r#type: format!("{:?}", self.kind),
            type_id: self.kind.0,
            flags: hex(self.flags),
            virtual_address: hex(self.address),
            file_offset: (self.file_state == "present").then(|| hex(self.offset)),
            file_state: (self.file_state).into(),
            size: hex(self.size),
            alignment: hex(self.align),
        };
        if let Some(instance) = instance
            && self.flags & elf::SHF_ALLOC.0 != 0
            && self.flags & elf::SHF_TLS.0 == 0
        {
            item.runtime_address = instance.relocate(self.address).map(hex);
        }
        item
    }
}

pub(crate) struct Note {
    pub offset: u64,
    pub name_length: u32,
    pub owner: Vec<u8>,
    pub kind: elf::NoteType,
    pub desc_offset: u64,
    pub desc_size: u64,
    pub state: &'static str,
}

impl Note {
    fn item(&self, index: usize) -> report::Note {
        let name = self.owner.strip_suffix(b"\0").unwrap_or(&self.owner);
        let kind = elf::NoteType::names(name).name(self.kind);
        report::Note {
            index: index as u32,
            file_offset: hex(self.offset),
            owner: (String::from_utf8_lossy(name)).into(),
            owner_truncated: self.owner.len() < self.name_length as usize,
            r#type: kind
                .map(str::to_owned)
                .unwrap_or_else(|| self.kind.0.to_string()),
            type_id: self.kind.0,
            description_size: hex(self.desc_size),
            decode_state: (self.state).into(),
        }
    }
}

// Walk only headers and bounded owner names. Descriptor bytes belong to the decoder.
pub(crate) struct NoteScan {
    start: u64,
    end: u64,
    offset: u64,
    align: u64,
    endian: Endianness,
}

impl NoteScan {
    pub fn new(
        offset: u64,
        size: u64,
        align: u64,
        length: u64,
        endian: Endianness,
    ) -> Result<Self> {
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= length)
            .ok_or_else(|| error("truncated ELF note region"))?;
        let align = match align {
            0..=4 => 4,
            8 => 8,
            _ => return Err(error("unsupported ELF note alignment")),
        };
        Ok(Self {
            start: offset,
            end,
            offset,
            align,
            endian,
        })
    }

    pub fn next(&mut self, file: &File) -> Result<Option<Note>> {
        let offset = self.offset;
        if offset == self.end {
            return Ok(None);
        }
        if self.end - offset < 12 {
            let mut tail = [0; 11];
            let tail = &mut tail[..(self.end - offset) as usize];
            file.read_exact_at(tail, offset)?;
            return if tail.iter().all(|&byte| byte == 0) {
                Ok(None)
            } else {
                Err(error("truncated ELF note header"))
            };
        }
        let mut header = [0; 12];
        file.read_exact_at(&mut header, offset)?;
        if header == [0; 12] {
            return Ok(None);
        }
        let field = |index| {
            let bytes = header[index..index + 4].try_into().unwrap();
            match self.endian {
                Endianness::Little => u32::from_le_bytes(bytes),
                Endianness::Big => u32::from_be_bytes(bytes),
            }
        };
        let name_length = field(0);
        let desc_size = u64::from(field(4));
        let name_offset = offset + 12;
        let align = |position: u64| {
            let padding = (self.align - (position - self.start) % self.align) % self.align;
            position.checked_add(padding)
        };
        let desc_offset = name_offset
            .checked_add(u64::from(name_length))
            .and_then(align)
            .ok_or_else(|| error("ELF note name offset overflows"))?;
        let desc_end = desc_offset
            .checked_add(desc_size)
            .filter(|end| *end <= self.end)
            .ok_or_else(|| error("truncated ELF note descriptor"))?;
        // Some producers omit padding after the final descriptor.
        self.offset = align(desc_end).unwrap_or(self.end).min(self.end);
        let mut owner = vec![0; (name_length as usize).min(MAX_NAME)];
        file.read_exact_at(&mut owner, name_offset)?;
        Ok(Some(Note {
            offset,
            name_length,
            owner,
            kind: elf::NoteType(field(8)),
            desc_offset,
            desc_size,
            state: "not_decoded",
        }))
    }
}

pub(crate) struct Inspection {
    pub programs: Vec<Program>,
    sections: Vec<Section>,
    notes: BTreeMap<u64, Note>,
    file_type: elf::FileType,
    machine: elf::Machine,
    is_64: bool,
    pub endian: Endianness,
    entry: u64,
    flags: u32,
    section_state: &'static str,
    section_headers: usize,
    program_state: &'static str,
    notes_partial: bool,
    note_records_left: usize,
    length: u64,
    kernel_core: bool,
    threads: Option<usize>,
    build_id: Option<String>,
    diagnostics: Vec<Diagnostic>,
}

impl Inspection {
    pub fn read(file: &ElfFile, kernel_core: bool) -> Result<Self> {
        match object::FileKind::parse(file)? {
            object::FileKind::Elf32 => {
                Self::read_header::<elf::FileHeader32<Endianness>>(file, kernel_core)
            }
            object::FileKind::Elf64 => {
                Self::read_header::<elf::FileHeader64<Endianness>>(file, kernel_core)
            }
            _ => Err(error("expected an ELF file")),
        }
    }

    fn read_header<H: FileHeader<Endian = Endianness>>(
        file: &ElfFile,
        kernel_core: bool,
    ) -> Result<Self> {
        let header = H::parse(file)?;
        let endian = header.endian()?;
        if header.e_version(endian) != u32::from(elf::EV_CURRENT.0)
            || usize::from(header.e_ehsize(endian)) != std::mem::size_of::<H>()
        {
            return Err(error("invalid ELF header version or size"));
        }
        let mut result = Self {
            programs: Vec::new(),
            sections: Vec::new(),
            notes: BTreeMap::new(),
            file_type: header.e_type(endian),
            machine: header.e_machine(endian),
            is_64: header.is_class_64(),
            endian,
            entry: header.e_entry(endian).into(),
            flags: header.e_flags(endian).0,
            section_state: "absent",
            section_headers: 0,
            program_state: "absent",
            notes_partial: false,
            note_records_left: MAX_NOTES,
            length: file.len().map_err(|_| error("ELF length unavailable"))?,
            kernel_core,
            threads: None,
            build_id: None,
            diagnostics: Vec::new(),
        };
        if let Err(issue) = result.read_programs(header, file) {
            result.program_state = "invalid";
            result.notes_partial = true;
            result.warn("ELF_PROGRAM_HEADERS", issue);
        }
        if let Err(issue) = result.read_sections(header, file) {
            result.section_state = "invalid";
            result.notes_partial = true;
            result.warn("ELF_SECTION_HEADERS", issue);
        }
        Ok(result)
    }

    pub fn is_supported_core(&self) -> bool {
        self.is_64 && self.endian == Endianness::Little && self.file_type == elf::ET_CORE
    }

    pub fn validate_core_programs(&self) -> Result<()> {
        if self.program_state == "invalid" {
            let detail = &self.diagnostics[0].message;
            return Err(error(format!(
                "invalid or oversized ELF core program header table: {detail}"
            )));
        }
        Ok(())
    }

    pub fn architecture(&self) -> Option<&'static str> {
        match self.machine {
            elf::EM_X86_64 => Some("x86_64"),
            elf::EM_AARCH64 => Some("aarch64"),
            elf::EM_386 => Some("x86"),
            elf::EM_ARM => Some("arm"),
            elf::EM_RISCV if self.is_64 => Some("riscv64"),
            elf::EM_RISCV => Some("riscv32"),
            _ => None,
        }
    }

    fn read_programs<H: FileHeader<Endian = Endianness>>(
        &mut self,
        header: &H,
        file: &ElfFile,
    ) -> Result<()> {
        let count = header.phnum(self.endian, file)?;
        if count > MAX_HEADERS || (count != 0 && header.e_phoff(self.endian).into() == 0) {
            return Err(error("invalid program header offset or count"));
        }
        let programs = header.program_headers(self.endian, file)?;
        if !programs.is_empty() {
            self.program_state = "present";
        }
        self.programs = programs
            .iter()
            .map(|program| Program {
                kind: program.p_type(self.endian),
                flags: program.p_flags(self.endian),
                address: program.p_vaddr(self.endian).into(),
                offset: program.p_offset(self.endian).into(),
                file_size: program.p_filesz(self.endian).into(),
                memory_size: program.p_memsz(self.endian).into(),
                align: program.p_align(self.endian).into(),
            })
            .collect();
        if self.programs.iter().any(|program| {
            program.kind != elf::PT_NULL
                && program.file_size != 0
                && program
                    .offset
                    .checked_add(program.file_size)
                    .is_none_or(|end| end > self.length)
        }) {
            self.warn(
                "ELF_PROGRAM_RANGE",
                "Some ELF segments exceed the file bounds",
            );
        }
        Ok(())
    }

    fn read_sections<H: FileHeader<Endian = Endianness>>(
        &mut self,
        header: &H,
        file: &ElfFile,
    ) -> Result<()> {
        let count = header.shnum(self.endian, file)?;
        if count > MAX_HEADERS || (count != 0 && header.e_shoff(self.endian).into() == 0) {
            return Err(error("invalid section header offset or count"));
        }
        let sections = header.section_headers(self.endian, file)?;
        if sections.is_empty() {
            return Ok(());
        }
        self.section_state = "present";
        self.section_headers = sections.len();
        let strings = if header.e_shstrndx(self.endian) == elf::SHN_UNDEF {
            None
        } else {
            let read_strings = || -> Result<&[u8]> {
                let index = header.shstrndx(self.endian, file)? as usize;
                let section = sections
                    .get(index)
                    .filter(|section| section.sh_type(self.endian) == elf::SHT_STRTAB)
                    .ok_or_else(|| error("invalid ELF section name table index or type"))?;
                if section.sh_size(self.endian).into() > MAX_SECTION_NAME_BYTES {
                    return Err(error("ELF section name table exceeds the reading budget"));
                }
                Ok(section.data(self.endian, file)?)
            };
            match read_strings() {
                Ok(strings) => Some(strings),
                Err(issue) => {
                    self.warn("ELF_SECTION_NAMES", issue);
                    None
                }
            }
        };
        let mut names_left = MAX_SECTION_NAME_BYTES as usize;
        let mut bad_name = false;
        let mut bad_range = false;
        for (index, section) in sections.iter().enumerate() {
            let kind = section.sh_type(self.endian);
            if kind == elf::SHT_NULL {
                continue;
            }
            let name = strings.and_then(|strings| {
                let start = section.sh_name(self.endian) as usize;
                let bytes = strings.get(start..)?;
                let prefix = &bytes[..bytes.len().min(MAX_NAME + 1)];
                let end = prefix.iter().position(|&byte| byte == 0)?;
                let name = String::from_utf8_lossy(&prefix[..end]);
                names_left = names_left.checked_sub(name.len())?;
                Some(name.into_owned())
            });
            bad_name |= name.is_none() && strings.is_some();
            let offset = section.sh_offset(self.endian).into();
            let size = section.sh_size(self.endian).into();
            let file_state = if kind == elf::SHT_NOBITS {
                "no_file_bytes"
            } else if offset
                .checked_add(size)
                .is_some_and(|end| end <= self.length)
            {
                "present"
            } else {
                bad_range = true;
                "invalid_range"
            };
            self.sections.push(Section {
                index,
                kind,
                flags: section.sh_flags(self.endian).0,
                name,
                address: section.sh_addr(self.endian).into(),
                offset,
                size,
                align: section.sh_addralign(self.endian).into(),
                file_state,
            });
        }
        if bad_name {
            self.warn(
                "ELF_SECTION_NAMES",
                "Some ELF section names are invalid or exceed the name budget",
            );
        }
        if bad_range {
            self.warn(
                "ELF_SECTION_RANGE",
                "Some ELF sections exceed the file bounds",
            );
        }
        Ok(())
    }

    fn warn(&mut self, code: &'static str, issue: impl std::fmt::Display) {
        if !self.diagnostics.iter().any(|row| row.code == code) {
            self.diagnostics
                .push(Diagnostic::new(code, issue.to_string(), None));
        }
    }

    pub fn note_issue(&mut self, issue: impl std::fmt::Display) {
        self.notes_partial = true;
        self.warn("ELF_NOTE_SCAN_PARTIAL", issue);
    }

    pub fn note_scan(&self, offset: u64, size: u64, align: u64) -> Result<NoteScan> {
        NoteScan::new(offset, size, align, self.length, self.endian)
    }

    pub fn has_note(&self, offset: u64) -> bool {
        self.notes.contains_key(&offset)
    }

    pub fn account_note(&mut self) -> Result<()> {
        self.note_records_left = self
            .note_records_left
            .checked_sub(1)
            .ok_or_else(|| error("ELF note scan exceeded its record budget"))?;
        Ok(())
    }

    pub fn record_note(&mut self, note: Note) {
        self.notes.entry(note.offset).or_insert(note);
    }

    pub fn scan_notes(&mut self, file: &File, programs_already_scanned: bool) {
        // Exact aliases need only one scan. Partial aliases are deduplicated
        // by the file offset of each record.
        let programs = self
            .programs
            .iter()
            .filter(|p| p.kind == elf::PT_NOTE && p.file_size != 0);
        let mut regions = BTreeMap::new();
        for p in programs {
            let align = if self.file_type == elf::ET_CORE {
                4
            } else {
                p.align
            };
            regions.insert(
                (p.offset, p.file_size),
                (!programs_already_scanned).then_some(align),
            );
        }
        for section in self
            .sections
            .iter()
            .filter(|s| s.kind == elf::SHT_NOTE && s.size != 0)
        {
            regions
                .entry((section.offset, section.size))
                .or_insert(Some(section.align));
        }
        for ((offset, size), align) in regions {
            let Some(align) = align else { continue };
            if self.note_records_left == 0 {
                self.note_issue("ELF note scan reached its record budget before the final region");
                break;
            }
            let result = (|| -> Result<()> {
                let mut scan = self.note_scan(offset, size, align)?;
                while let Some(note) = scan.next(file)? {
                    self.account_note()?;
                    self.record_note(note);
                }
                Ok(())
            })();
            if let Err(issue) = result {
                self.note_issue(issue);
            }
        }
        if let Some(note) = self.notes.values_mut().find(|note| {
            note.owner == b"GNU\0"
                && note.kind == elf::NT_GNU_BUILD_ID
                && (1..=64).contains(&note.desc_size)
        }) {
            let mut id = [0; 64];
            let id = &mut id[..note.desc_size as usize];
            if file.read_exact_at(id, note.desc_offset).is_ok() {
                self.build_id = Some(modules::id_hex(id));
                note.state = "decoded";
            } else {
                note.state = "unavailable";
                self.warn("ELF_BUILD_ID", "GNU build ID descriptor is unreadable");
            }
        }
    }

    pub fn set_core_threads(&mut self, count: usize) {
        self.threads = Some(count);
    }

    pub fn summary(&self) -> report::Summary {
        let section_names = |test: fn(&str) -> bool| {
            let found = self
                .sections
                .iter()
                .any(|section| section.name.as_deref().is_some_and(test));
            if !found && self.sections.iter().any(|section| section.name.is_none()) {
                None
            } else {
                Some(found)
            }
        };
        let section_available = self.section_state != "invalid";
        let registers = match self.threads {
            Some(count) if count != 0 => "available",
            Some(_) => "unavailable",
            None if self.kernel_core => "unavailable",
            None if self.file_type == elf::ET_CORE => "not_decoded",
            None => "not_applicable",
        };
        report::Summary {
            path: None,
            instance: None,
            core_diagnostics: None,
            view: ("summary").into(),
            elf_type: format!("{:?}", self.file_type),
            source: (if self.kernel_core {
                "linux_live_kernel_core"
            } else {
                "file"
            })
            .into(),
            architecture: self.architecture().map(Into::into),
            machine: format!("{:?}", self.machine),
            class: if self.is_64 { 64 } else { 32 },
            endianness: (if self.endian == Endianness::Little {
                "little"
            } else {
                "big"
            })
            .into(),
            entry: hex(self.entry),
            flags: hex(u64::from(self.flags)),
            build_id: self.build_id.clone(),
            logical_size: hex(self.length),
            program_table: (self.program_state).into(),
            program_headers: (self.program_state != "invalid")
                .then_some(self.programs.len() as u32),
            load_segments: (self.program_state != "invalid").then(|| {
                self.programs
                    .iter()
                    .filter(|p| p.kind == elf::PT_LOAD)
                    .count() as u32
            }),
            note_segments: (self.program_state != "invalid").then(|| {
                self.programs
                    .iter()
                    .filter(|p| p.kind == elf::PT_NOTE)
                    .count() as u32
            }),
            section_table: (self.section_state).into(),
            section_headers: section_available.then_some(self.section_headers as u32),
            sections: section_available.then_some(self.sections.len() as u32),
            note_records: self.notes.len() as u32,
            note_scan: (if self.notes_partial {
                "partial"
            } else {
                "complete"
            })
            .into(),
            thread_registers: (registers).into(),
            threads: self.threads.map(|n| n as u32),
            symtab_section: section_available
                .then(|| self.sections.iter().any(|s| s.kind == elf::SHT_SYMTAB)),
            dynsym_section: section_available
                .then(|| self.sections.iter().any(|s| s.kind == elf::SHT_DYNSYM)),
            dwarf_section: section_available
                .then(|| {
                    section_names(|name| {
                        matches!(
                            name,
                            ".debug_info" | ".zdebug_info" | ".debug_info.dwo" | ".zdebug_info.dwo"
                        )
                    })
                })
                .flatten(),
            btf_section: section_available
                .then(|| section_names(|name| name == ".BTF"))
                .flatten(),
            diagnostics: self.diagnostics.iter().map(Into::into).collect(),
        }
    }

    pub fn query(
        &self,
        args: &ElfInfoRequest,
        instance: Option<modules::Instance>,
    ) -> Result<ElfReport> {
        let view = args.view.as_deref().unwrap_or("summary");
        let kind = args.r#type.as_deref();
        let name = args.name.as_deref();
        let info = instance.map(|i| report::InstanceInfo {
            base: hex(i.base),
            load_bias: modules::signed_hex(i.bias),
        });
        let mut result = match view {
            "summary" => {
                let mut summary = self.summary();
                summary.instance = info;
                return Ok(ElfReport::Summary(Box::new(summary)));
            }
            "segments" => page(
                args,
                "segments",
                self.programs
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| type_matches(kind, p.kind.name(), p.kind.0)),
                |(index, p)| Item::Segment(p.item(index, instance)),
            )?,
            "sections" => page(
                args,
                "sections",
                self.sections.iter().filter(|s| {
                    type_matches(kind, s.kind.name(), s.kind.0)
                        && name.is_none_or(|name| s.name.as_deref() == Some(name))
                }),
                |s| Item::Section(s.item(instance)),
            )?,
            "notes" => page(
                args,
                "notes",
                self.notes.values().enumerate().filter(|(_, n)| {
                    let owner = n.owner.strip_suffix(b"\0").unwrap_or(&n.owner);
                    type_matches(kind, elf::NoteType::names(owner).name(n.kind), n.kind.0)
                        && name.is_none_or(|name| {
                            name.as_bytes() == owner && n.owner.len() == n.name_length as usize
                        })
                }),
                |(index, n)| Item::Note(n.item(index)),
            )?,
            "address" => self.address(args, instance)?,
            _ => return Err(error("invalid ELF view")),
        };
        result.diagnostics = Some(self.diagnostics.iter().map(Into::into).collect());
        if view == "notes" {
            result.note_scan = Some(
                if self.notes_partial {
                    "partial"
                } else {
                    "complete"
                }
                .into(),
            )
        }
        result.instance = info;
        Ok(ElfReport::Page(Box::new(result)))
    }
    fn address(&self, args: &ElfInfoRequest, instance: Option<modules::Instance>) -> Result<Page> {
        let input = address(args.address.as_deref().unwrap_or_default())?;
        let virtual_address = if args.runtime.unwrap_or(false) {
            let instance =
                instance.ok_or_else(|| error("runtime address requires a live module instance"))?;
            u64::try_from(i128::from(input) - instance.bias).map_err(|_| {
                error("runtime address cannot be translated to an ELF virtual address")
            })?
        } else {
            input
        };
        let matches = self.programs.iter().enumerate().filter_map(|(index, p)| {
            let delta = virtual_address.checked_sub(p.address)?;
            (p.kind == elf::PT_LOAD && delta < p.memory_size).then_some((index, p, delta))
        });
        let mut result = page(args, "address", matches, |(index, p, delta)| {
            let file_offset = p
                .offset
                .checked_add(delta)
                .filter(|offset| delta < p.file_size && *offset < self.length);
            let state = if file_offset.is_some() {
                "file_backed"
            } else if delta < p.file_size {
                "invalid_file_range"
            } else if self.file_type == elf::ET_CORE {
                "not_captured"
            } else {
                "zero_fill"
            };
            Item::Address(report::Address {
                segment_index: index as u32,
                segment: p.item(index, instance),
                file_offset: file_offset.map(hex),
                state: state.into(),
            })
        })?;
        result.virtual_address = Some(hex(virtual_address));
        result.runtime_address = instance.and_then(|i| i.relocate(virtual_address)).map(hex);
        Ok(result)
    }
}

pub(crate) fn address(text: &str) -> Result<u64> {
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or_else(|| error("expected a 0x-prefixed unsigned 64-bit ELF address"))
}

pub(crate) fn validate(args: &ElfInfoRequest) -> Result<()> {
    use std::path::Path;
    if args
        .path
        .as_ref()
        .is_some_and(|path| !Path::new(path).is_absolute())
    {
        return Err(error("elf_info requires an absolute server path"));
    }
    if args.path.is_some() && args.module.is_some() {
        return Err(error("elf_info accepts either path or module"));
    }
    let view = args.view.as_deref().unwrap_or("summary");
    if !matches!(
        view,
        "summary" | "segments" | "sections" | "notes" | "address"
    ) {
        return Err(error(
            "elf_info view must be summary, segments, sections, notes or address",
        ));
    }
    if (args.address.is_some() != (view == "address"))
        || (args.runtime.is_some() && (view != "address" || args.module.is_none()))
    {
        return Err(error(
            "address is required only for the address view; runtime requires a live module",
        ));
    }
    if let Some(input) = &args.address {
        address(input)?;
    }
    if let Some(instance) = &args.instance {
        if args.module.is_none() {
            return Err(error("instance requires a live module"));
        }
        address(instance)?;
    }
    if (view == "summary" && (args.offset.is_some() || args.limit.is_some()))
        || (args.name.is_some() && !matches!(view, "sections" | "notes"))
        || (args.r#type.is_some() && !matches!(view, "segments" | "sections" | "notes"))
    {
        return Err(error(
            "these filters or pagination fields do not apply to this ELF view",
        ));
    }
    if let Some(limit) = args.limit
        && !(1..=MAX_PAGE as u32).contains(&limit)
    {
        return Err(error(format!("elf_info limit must be in 1..={MAX_PAGE}")));
    }
    Ok(())
}

fn type_matches(filter: Option<&str>, name: Option<&str>, number: u32) -> bool {
    filter.is_none_or(|filter| name == Some(filter) || filter.parse::<u32>().ok() == Some(number))
}

fn page<T>(
    args: &ElfInfoRequest,
    view: &str,
    rows: impl Iterator<Item = T>,
    render: impl Fn(T) -> Item,
) -> Result<Page> {
    let offset = args.offset.unwrap_or_default() as usize;
    let limit = args.limit.map_or(DEFAULT_PAGE, |limit| limit as usize);
    let mut items = Vec::new();
    let mut total = 0;
    for row in rows {
        if (offset..offset.saturating_add(limit)).contains(&total) {
            items.push(render(row));
        }
        total += 1;
    }
    let next = offset.saturating_add(items.len());
    Ok(Page {
        view: view.into(),
        items,
        offset: offset as u32,
        total: total as u32,
        next_offset: (next < total).then_some(next as u32),
        ..Default::default()
    })
}

pub(crate) fn is_kernel_core(file: &File) -> bool {
    use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
    fstatfs(file).is_ok_and(|fs| fs.filesystem_type() == PROC_SUPER_MAGIC)
        && file
            .metadata()
            .ok()
            .zip(std::fs::metadata("/proc/kcore").ok())
            .is_some_and(|(file, kcore)| file.dev() == kcore.dev() && file.ino() == kcore.ino())
}
