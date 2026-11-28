//! Source lines for a reference, read from an object's DWARF line table
//! with its relocations applied, as GNU ld (bfd_find_nearest_line) and
//! ld.lld (getSrcMsg) put them in undefined-symbol reports.
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_input_types::FileRef;
use std::cell::RefCell;
use std::sync::Arc;

/// Where a line-table row puts code: its file as each reference names it.
#[derive(Clone)]
pub struct SourceLine {
    /// GNU's path: the file under its directory, under the compilation
    /// directory when that is relative.
    pub(crate) gnu: String,
    /// The table's file name, as lld prints it first.
    pub(crate) name: String,
    /// The file under the directory the table itself names, if any (lld's
    /// parenthesized path).
    pub(crate) full: Option<String>,
    pub(crate) line: u64,
}

type Rows = Arc<Vec<(u64, Option<SourceLine>)>>;

/// An allocated section's addresses, after its index, in a relocated table.
const SECTION_SHIFT: u32 = 40;

/// Each file's rows, parsed once, keyed by section in their high bits.
#[derive(Default)]
pub struct LineCache {
    rows: RefCell<rustc_hash::FxHashMap<usize, Rows>>,
}

impl LineCache {
    pub(crate) fn find(
        &self,
        files: &[FileRef<'_>],
        (file, section, offset): (usize, usize, u64),
    ) -> Option<SourceLine> {
        let rows = self
            .rows
            .borrow_mut()
            .entry(file)
            .or_insert_with(|| Arc::new(rows(&files[file]).unwrap_or_default()))
            .clone();
        let key = ((section as u64 + 1) << SECTION_SHIFT) + offset;
        let at = rows.partition_point(|&(address, _)| address <= key);
        let (address, line) = rows.get(at.checked_sub(1)?)?;
        // Only a row of the same section.
        (address >> SECTION_SHIFT == section as u64 + 1).then(|| line.clone()).flatten()
    }
}

/// `name`'s bytes with every relocation applied: a reference into an
/// allocated section takes its index, plus one, in bits 40 and up and its
/// offset below; one into a debug section its offset in that section.
fn relocated(object: &FileRef<'_>, name: &[u8]) -> Option<Vec<u8>> {
    let index = (0..object.sections.len()).find(|&i| object.section_name(&object.sections[i]) == name)?;
    let mut bytes = object.section_bytes(index).ok()?.to_vec();
    let arch = Arch::from_machine_class(object.e_machine, object.elf32)?;
    let Ok(relocations) = object.relas_for(index) else { return Some(bytes) };
    for relocation in relocations {
        let Some(width) = bald_output_debug_relocs::absolute_width(arch, relocation.rtype()) else { continue };
        let at = usize::try_from(relocation.r_offset).ok()?;
        let field = bytes.get_mut(at..at + width)?;
        let read = |field: &[u8]| {
            let mut value = 0u64;
            for (index, &byte) in field.iter().enumerate() {
                let shift = if object.big_endian { 8 * (field.len() - 1 - index) } else { 8 * index };
                value |= u64::from(byte) << shift;
            }
            value
        };
        // REL targets keep the addend in the field.
        let addend = if arch.uses_rela() { relocation.r_addend as u64 } else { read(field) };
        let symbol = relocation.sym() as usize;
        // A relocation naming no symbol (a damaged object) leaves the
        // section unread: the diagnostic goes without a source line.
        let value = object.symbols.get(symbol)?.st_value;
        let base = match object.sym_real_section(symbol) {
            Some(id) if object.sections[id.index()].sh_flags & SHF_ALLOC == 0 => value,
            Some(id) => ((id.index() as u64 + 1) << SECTION_SHIFT) + value,
            None => value,
        };
        let value = base.wrapping_add(addend);
        for (index, byte) in field.iter_mut().enumerate() {
            let shift = if object.big_endian { 8 * (width - 1 - index) } else { 8 * index };
            *byte = (value >> shift) as u8;
        }
    }
    Some(bytes)
}

fn rows(object: &FileRef<'_>) -> Option<Vec<(u64, Option<SourceLine>)>> {
    let section = |name: &[u8]| relocated(object, name).unwrap_or_default();
    let names: [&[u8]; 6] =
        [b".debug_info", b".debug_abbrev", b".debug_line", b".debug_str", b".debug_line_str", b".debug_str_offsets"];
    let data: Vec<Vec<u8>> = names.iter().map(|name| section(name)).collect();
    if data[2].is_empty() {
        return None;
    }
    let endian = if object.big_endian { gimli::RunTimeEndian::Big } else { gimli::RunTimeEndian::Little };
    let slice = |index: usize| gimli::EndianSlice::new(&data[index], endian);
    let dwarf = gimli::Dwarf {
        debug_info: slice(0).into(),
        debug_abbrev: slice(1).into(),
        debug_line: slice(2).into(),
        debug_str: slice(3).into(),
        debug_line_str: slice(4).into(),
        debug_str_offsets: slice(5).into(),
        ..Default::default()
    };
    let mut rows = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let Some(program) = unit.line_program.clone() else { continue };
        let comp_dir = unit.comp_dir.map(|dir| String::from_utf8_lossy(dir.slice()).into_owned());
        let mut program_rows = program.rows();
        while let Ok(Some((header, row))) = program_rows.next_row() {
            let address = row.address();
            if address >> SECTION_SHIFT == 0 {
                continue;
            }
            if row.end_sequence() {
                rows.push((address, None));
                continue;
            }
            let line = row.line().map_or(0, std::num::NonZeroU64::get);
            let entry = row.file(header).and_then(|file| {
                let name = text(&dwarf, &unit, file.path_name())?;
                let dir = file.directory(header).and_then(|dir| text(&dwarf, &unit, dir));
                // lld names the directory only when the table lists one:
                // DWARF 4's index 0 is the compilation directory it omits.
                let listed = header.version() >= 5 || file.directory_index() != 0;
                Some((name, dir, listed))
            });
            let Some((name, dir, listed)) = entry else {
                rows.push((address, None));
                continue;
            };
            let join = |dir: &str, name: &str| format!("{}/{name}", dir.trim_end_matches('/'));
            let gnu = match dir.as_deref() {
                _ if name.starts_with('/') => name.clone(),
                Some(dir) if dir.starts_with('/') => join(dir, &name),
                Some(dir) => comp_dir.as_deref().map_or_else(|| join(dir, &name), |comp| join(&join(comp, dir), &name)),
                None => comp_dir.as_deref().map_or_else(|| name.clone(), |comp| join(comp, &name)),
            };
            let full = dir.filter(|_| listed && !name.starts_with('/')).map(|dir| join(&dir, &name));
            rows.push((address, Some(SourceLine { gnu, name, full, line })));
        }
    }
    rows.sort_by_key(|&(address, _)| address);
    Some(rows)
}

type Reader<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;

fn text<'a>(
    dwarf: &gimli::Dwarf<Reader<'a>>,
    unit: &gimli::Unit<Reader<'a>>,
    value: gimli::AttributeValue<Reader<'a>>,
) -> Option<String> {
    dwarf.attr_string(unit, value).ok().map(|s| String::from_utf8_lossy(s.slice()).into_owned())
}
