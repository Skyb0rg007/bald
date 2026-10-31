//! GNU unpaged LOAD grouping after explicit section VMAs are known.
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::SHF_TLS;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;

pub(super) fn groups(
    original: &[(usize, usize, u32)],
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    page: u64,
    section_start: &[(String, u64)],
) -> Vec<Segment> {
    let mut result: Vec<Segment> = Vec::with_capacity(original.len());
    for &(start, end, flags) in original {
        let first = &outputs[order[start]];
        let merge = result.last().is_some_and(|previous| {
            let last = &outputs[order[previous.last]];
            let end = last.addr.saturating_add(last.size);
            !bald_layout_builtin_segments::orphan_placement(&first.name, section_start)
                && !bald_layout_builtin_segments::orphan_placement(&last.name, section_start)
                && previous.last + 1 == start
                && first.addr >= end
                && first.addr < align_up(end, page).saturating_add(page)
                && (!last.is_nobits() || last.flags & SHF_TLS != 0 || first.is_nobits())
        });
        if merge {
            let previous = result.last_mut().unwrap();
            previous.last = end;
            previous.flags |= flags;
        } else {
            result.push(Segment {
                first: start,
                last: end,
                flags,
                vaddr: 0,
                paddr: 0,
                offset: 0,
                filesz: 0,
                memsz: 0,
                align: 0,
            });
        }
    }
    result
}

pub(super) fn same(a: &[Segment], b: &[Segment]) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|a| b.iter().any(|b| a.first == b.first && a.last == b.last))
}
