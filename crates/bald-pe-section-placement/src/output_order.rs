//! Final PE output-section ordering.
use bald_coff_types::{IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use bald_pe_write_plan::OutSec;
use bald_pe_write_types::OutputSectionId;
pub fn output_order(outsecs: &[OutSec]) -> Vec<OutputSectionId> {
    output_order_with_text(outsecs, None)
}

/// GNU's built-in PE script orders the standard output sections explicitly.
/// Reorder the existing list so merged or empty sections remain excluded.
pub fn order_gnu_sections(outsecs: &[OutSec], order: &mut [OutputSectionId]) {
    order.sort_by_key(|&index| {
        let section = &outsecs[index.index()];
        let name = section.name.as_slice();
        // GNU puts a read-only orphan (`.buildid`) right after `.rdata`,
        // ahead of the `.eh_frame` statement that follows it.
        let (rank, orphan) = match name {
            b".text" => (0, false),
            b".data" => (1, false),
            b".rdata" | b".cvinfo" | b".buildid" => (2, false),
            b".eh_frame" => (2, true),
            b".pdata" => (3, false),
            b".xdata" => (4, false),
            b".bss" => (5, false),
            b".edata" => (6, false),
            b".idata" => (7, false),
            b".CRT" => (8, false),
            b".tls" => (9, false),
            b".rsrc" => (10, false),
            b".reloc" => (11, false),
            name if name.starts_with(b".debug_") => (12, false),
            _ if section.chars & IMAGE_SCN_MEM_EXECUTE != 0 => (0, true),
            _ if section.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 => (5, true),
            _ if section.chars & IMAGE_SCN_MEM_WRITE != 0 => (1, true),
            _ => (2, true),
        };
        (rank, orphan, name == b".eh_frame", dwarf_rank(name), index)
    });
}

pub fn output_order_with_text(outsecs: &[OutSec], text: Option<OutputSectionId>) -> Vec<OutputSectionId> {
    // A rename preserves textSec's position; a merge's shadow .text uses destination order.
    let renamed_text = text
        .filter(|id| outsecs[id.index()].name != b".text")
        .filter(|_| !outsecs.iter().any(|section| section.name == b".text"));
    let order_key = |name: &[u8]| match name {
        b".text" => 0,
        b".bss" => 1,
        b".rdata" | b".cvinfo" => 2,
        b".buildid" => 3,
        b".data" => 4,
        b".pdata" => 5,
        b".idata" => 6,
        b".edata" => 7,
        b".didat" => 8,
        b".rsrc" => 9,
        b".reloc" => 10,
        b".ctors" => 11,
        b".dtors" => 12,
        _ => 13,
    };
    let mut order: Vec<_> = (0..outsecs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .filter(|&index| outsecs[index.index()].size > 0)
        .collect();
    order.sort_by_key(|&index| {
        let section = &outsecs[index.index()];
        let name = &section.name;
        (
            section.chars & IMAGE_SCN_MEM_DISCARDABLE != 0,
            name.as_slice() == b".rsrc",
            if renamed_text == Some(index) {
                0
            } else {
                let rank = order_key(name);
                if rank < 13
                    && bald_pe_section_plan::attributes::standard_characteristics(name)
                        .is_some_and(|chars| chars != section.chars & bald_coff_types::OUTPUT_CHARACTERISTICS_MASK)
                {
                    13
                } else {
                    rank
                }
            },
            name.as_slice(),
            index,
        )
    });
    order
}

/// GNU ld's PE script order for the DWARF sections it names.
fn dwarf_rank(name: &[u8]) -> usize {
    const ORDER: &[&[u8]] = &[
        b".debug_aranges",
        b".debug_pubnames",
        b".debug_info",
        b".debug_abbrev",
        b".debug_line",
        b".debug_frame",
        b".debug_str",
        b".debug_loc",
        b".debug_macinfo",
        b".debug_weaknames",
        b".debug_funcnames",
        b".debug_typenames",
        b".debug_varnames",
        b".debug_pubtypes",
        b".debug_ranges",
        b".debug_types",
        b".debug_addr",
        b".debug_line_str",
        b".debug_loclists",
        b".debug_macro",
        b".debug_names",
        b".debug_rnglists",
        b".debug_str_offsets",
        b".debug_sup",
        b".debug_gdb_scripts",
    ];
    ORDER.iter().position(|&known| known == name).unwrap_or(ORDER.len())
}
