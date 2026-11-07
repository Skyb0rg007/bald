//! One local symbol's value, computed on demand.
//!
//! A thunk-planning layout is discarded once its plan is made, and planning
//! reads only its branch targets' values. Rather than assign every local of
//! every input (Chrome holds tens of millions), it asks for these alone.
//! This is the value `bald_layout_assign_locals` assigns to a local of a file
//! without IFUNCs when no section has relaxation deletions.
use bald_elf_types::STT_SECTION;
use bald_input_types::{FileId, InputSectionId, InputSymbolId, ObjectFile};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{DROPPED, Deletions, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_script_types::EhFrames;

/// The layout tables a local's value reads.
#[derive(Clone, Copy)]
pub struct LocalLayout<'a, 'link> {
    pub placements: &'a [&'link mut [Placement]],
    pub outsecs: &'a [OutputSection],
    pub merge: &'a [FragMap<'link>],
    pub eh: &'a EhFrames,
    pub eh_sec: Option<OutputSectionId>,
}

/// Whether `object`'s locals can be valued here, in a layout without
/// relaxation deletions: it has no IFUNC.
#[inline]
pub fn eligible(object: &ObjectFile<'_>) -> bool {
    !object.symbol_features.has_ifunc()
}

/// Local symbol `index` of `object` (input file `file_index`), which must be
/// `eligible`, in a layout without relaxation deletions.
pub fn value(layout: LocalLayout<'_, '_>, file_index: usize, object: &ObjectFile<'_>, index: usize) -> u64 {
    let symbol = &object.symbols[index];
    let undefined = symbol.is_undef();
    let placed = object
        .sym_real_section(index)
        .and_then(|section| layout.placements[file_index].get(section.index()).map(|placement| (section, placement)));
    let discarded_merge = symbol.sym_type() != STT_SECTION
        && placed.is_some_and(|(_, placement)| {
            placement.out_sec == MERGE_SEC && layout.merge[placement.merge_map().index()].is_discarded(symbol.st_value)
        });
    let dropped = discarded_merge
        || placed.is_some_and(|(_, placement)| placement.out_sec == DROPPED || placement.out_sec == EH_FRAME_SEC);
    let mut value = 0;
    if !undefined
        && let Some((section, placement)) = placed
        && placement.out_sec == EH_FRAME_SEC
        && let Some(address) = layout.eh.label(
            (layout.eh_sec, layout.outsecs),
            InputSectionId::new(FileId::from_usize_unchecked(file_index), section),
            symbol.st_value,
        )
    {
        value = address;
    }
    if !undefined && !dropped {
        value = if !symbol.is_abs()
            && let Some((_, placement)) = placed
            && placement.out_sec.output_section().is_some()
        {
            layout.outsecs[placement.out_sec.output_index()]
                .addr
                .wrapping_add(placement.offset)
                .wrapping_add(symbol.st_value)
        } else {
            bald_layout_assign_symbols::section_sym_value(
                object,
                InputSymbolId::from_usize_unchecked(file_index, index),
                placed,
                layout.outsecs,
                layout.merge,
                &Deletions::default(),
            )
            .unwrap_or(0)
        };
        if object.elf32 {
            value &= u64::from(u32::MAX);
        }
    }
    value
}
