//! Personality rules for FDE targets and unwind search tables.
use anyhow::Result;
use bald_input_types::{FileId, FileRef, InputSectionId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashSet;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Table {
    #[default]
    All,
    Unique,
    Omit,
    Empty,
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

/// Conservative function-PC coordinates, one entry per output section.
#[derive(Clone)]
pub struct Span {
    pub section: usize,
    pub low: u64,
    pub high: u64,
}
#[derive(Clone)]
pub enum Location {
    Omit,
    Unknown,
    Known(usize, u64, bool),
}
pub struct HeaderPlan {
    pub table: Table,
    pub count: usize,
    pub spans: Vec<Span>,
    pub exact: bool,
}
/// Monotonic sections need no per-FDE set. Reordered coordinates replay exactly.
pub fn header_plan<I>(locations: I) -> Result<HeaderPlan>
where
    I: Iterator<Item = Result<Location>> + Clone,
{
    let (mut count, mut unordered, mut exact) = (0, false, false);
    let mut spans: Vec<Span> = Vec::new();
    for location in locations.clone() {
        count += 1;
        let (section, offset) = match location? {
            Location::Omit => {
                return Ok(HeaderPlan {
                    table: Table::Omit,
                    count: 0,
                    spans: Vec::new(),
                    exact: false,
                });
            }
            Location::Unknown => {
                exact = true;
                continue;
            }
            Location::Known(section, offset, needs_exact) => {
                exact |= needs_exact;
                (section, offset)
            }
        };
        if spans.len() <= section {
            spans.resize_with(section + 1, || Span {
                section: usize::MAX,
                low: 0,
                high: 0,
            });
        }
        let span = &mut spans[section];
        if span.section == usize::MAX {
            *span = Span {
                section,
                low: offset,
                high: offset,
            };
        } else {
            unordered |= offset <= span.high;
            span.high = offset;
        }
    }
    if !unordered {
        return Ok(HeaderPlan {
            table: Table::All,
            count,
            spans,
            exact,
        });
    }
    for span in &mut spans {
        span.low = u64::MAX;
        span.high = 0;
    }
    let mut seen = FxHashSet::with_capacity_and_hasher(count, Default::default());
    let mut unknown = 0;
    for location in locations {
        match location? {
            Location::Known(section, offset, _) => {
                seen.insert((section, offset));
                spans[section].low = spans[section].low.min(offset);
                spans[section].high = spans[section].high.max(offset);
            }
            Location::Unknown => unknown += 1,
            Location::Omit => unreachable!("validated FDE location"),
        }
    }
    let unique = seen.len() + unknown;
    Ok(HeaderPlan {
        table: if unique == count {
            Table::All
        } else {
            Table::Unique
        },
        count: unique,
        spans,
        exact,
    })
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
pub const fn input(records: usize, lld: bool) -> Input {
    if records == 0 {
        Input::None
    } else if lld {
        Input::Lld
    } else {
        Input::Gnu
    }
}
