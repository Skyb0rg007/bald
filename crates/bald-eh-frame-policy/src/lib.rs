//! Personality rules for FDE targets and unwind search tables.
use anyhow::{Result, bail};
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashSet;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Table {
    #[default]
    All,
    Unique,
    Omit,
}
#[derive(Clone, Copy, Default)]
pub struct Policy {
    pub lld: bool,
    pub pic: bool,
    pub header: bool,
}

/// Follow global resolution before asking which section an FDE describes.
#[inline]
pub fn section_target(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    file: FileId,
    symbol: u32,
) -> Option<(InputSectionId, u64)> {
    let object = &files[file.index()];
    let index = symbol as usize;
    object.symbols.get(index)?;
    let (file, index) = if index >= object.first_global {
        let id = *resolution.file_globals[file.index()].get(index - object.first_global)?;
        let Definition::Section(definition) = resolution.globals[id.index()].def else {
            return None;
        };
        (definition.file, definition.sym.index())
    } else {
        (file, index)
    };
    let object = &files[file.index()];
    let section = object.sym_real_section(index)?;
    Some((
        InputSectionId::new(file, section),
        object.symbols[index].st_value,
    ))
}

/// Most compiler FDEs progress monotonically within each output section.
/// Those need only one small entry per output section, with no per-FDE set.
/// Aliases or reordered inputs take the exact replay path.
pub fn header_plan<I>(locations: I, lld: bool) -> Result<(Table, usize)>
where
    I: Iterator<Item = Result<Option<(usize, u64)>>> + Clone,
{
    let mut count = 0;
    let mut previous: Vec<Option<u64>> = Vec::new();
    let mut unordered = false;
    for location in locations.clone() {
        count += 1;
        let Some((section, offset)) = location? else {
            return Ok((Table::Omit, 0));
        };
        if previous.len() <= section {
            previous.resize(section + 1, None);
        }
        unordered |= previous[section].is_some_and(|old| offset <= old);
        previous[section] = Some(offset);
    }
    if !unordered {
        return Ok((Table::All, count));
    }
    let mut seen = FxHashSet::with_capacity_and_hasher(count, Default::default());
    for location in locations {
        let key = location?.expect("validated FDE target");
        if !seen.insert(key) && !lld {
            bail!("overlapping FDEs in .eh_frame");
        }
    }
    Ok((
        if seen.len() == count {
            Table::All
        } else {
            Table::Unique
        },
        seen.len(),
    ))
}

/// Called only for GNU PIC absolute fields. Decode this section once, lazily.
pub fn converted_field(
    object: &bald_input_types::ObjectFile<'_>,
    section: usize,
    relocation: bald_elf_abi::Rela,
    resolution: &Resolution<'_>,
    globals: &[bald_input_types::GlobalId],
    fields: &mut Option<Vec<u64>>,
) -> Result<bool> {
    let symbol = relocation.sym() as usize;
    let defined = if symbol < object.first_global {
        object.sym_real_section(symbol).is_some()
    } else {
        globals
            .get(symbol - object.first_global)
            .is_some_and(|global| {
                matches!(
                    resolution.globals[global.index()].def,
                    Definition::Section(_)
                )
            })
    };
    if !defined {
        return Ok(false);
    }
    if fields.is_none() {
        *fields = Some(bald_eh_frame_read::relative::pc_fields(
            object.section_bytes(section)?,
            if object.elf32 { 4 } else { 8 },
            object.big_endian,
        )?);
    }
    Ok(fields
        .as_ref()
        .unwrap()
        .binary_search(&{ relocation.r_offset })
        .is_ok())
}

/// Input EH presence and personality for linker-generated unwind policy.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Input {
    #[default]
    None,
    Gnu,
    Lld,
}

#[inline]
pub fn input(
    files: &[bald_input_types::FileRef<'_>],
    sections: &[bald_input_types::InputSectionId],
    lld: bool,
) -> Input {
    if !sections.iter().any(|section| {
        files[section.file().index()]
            .section_geometry(section.section().index())
            .0
            != 0
    }) {
        Input::None
    } else if lld {
        Input::Lld
    } else {
        Input::Gnu
    }
}
