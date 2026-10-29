//! BFD reserves a LOAD's original physical extent when AT moves it backwards.
use anyhow::Result;
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Phdr;
use bald_elf_types::PT_LOAD;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_script_sections::Sections;

pub(super) fn apply(
    sc: &Sections,
    sections: &mut [OutputSection],
    order: &[OutputSectionId],
    anchors: &[i64],
    headers: &mut [Phdr],
    file_end: &mut u64,
) -> Result<()> {
    if sc.lld
        || !sc
            .phdrs()
            .iter()
            .any(|decl| decl.p_type == PT_LOAD && decl.at.is_some())
    {
        return Ok(());
    }
    let members = super::phdr_members_with_anchors(sc, sections, order, anchors)?;
    let mut loads: Vec<_> = sc
        .phdrs()
        .iter()
        .enumerate()
        .filter(|(index, decl)| {
            decl.p_type == PT_LOAD && decl.at.is_some() && !members[*index].is_empty()
        })
        .map(|(index, _)| index)
        .collect();
    loads.sort_by_key(|&index| headers[index].p_offset);
    for index in loads {
        let header = &headers[index];
        let lowest = members[index]
            .iter()
            .map(|&s| &sections[s])
            .min_by_key(|s| s.lma)
            .unwrap();
        let base = lowest
            .lma
            .saturating_sub(lowest.addr.saturating_sub(header.p_vaddr));
        let padding = base.saturating_since(Lma::new(header.p_paddr));
        if sc.default_precedes && lowest.script_index().is_none() && Lma::new(header.p_paddr) > base
        {
            bald_layout_script_output::map_prefix_at(
                sections,
                &members[index],
                headers,
                index,
                file_end,
            )?;
            continue;
        }
        if padding == 0 {
            continue;
        }
        let first = members[index]
            .iter()
            .map(|&s| &sections[s])
            .filter(|s| !s.is_nobits())
            .map(|s| FileOffset::new(header.p_offset) + (s.lma - base))
            .min();
        headers[index].p_memsz = headers[index].p_memsz.checked_add(padding).ok_or_else(|| {
            bald_error::implementation::missing("PHDRS AT memory extent exceeds the address space")
        })?;
        let Some(first) = first else {
            continue;
        };
        headers[index].p_filesz =
            headers[index]
                .p_filesz
                .checked_add(padding)
                .ok_or_else(|| {
                    bald_error::implementation::missing(
                        "PHDRS AT file extent exceeds the address space",
                    )
                })?;
        for section in sections
            .iter_mut()
            .filter(|section| section.offset >= first)
        {
            section.offset = section.offset.checked_add(padding).ok_or_else(|| {
                bald_error::implementation::missing(
                    "PHDRS AT section offset exceeds the address space",
                )
            })?;
        }
        for (other, header) in headers.iter_mut().enumerate() {
            if other != index && header.p_offset >= first.get() {
                header.p_offset = header.p_offset.checked_add(padding).ok_or_else(|| {
                    bald_error::implementation::missing(
                        "PHDRS AT segment offset exceeds the address space",
                    )
                })?;
            }
        }
        *file_end = file_end.checked_add(padding).ok_or_else(|| {
            bald_error::implementation::missing("PHDRS AT output size exceeds the address space")
        })?;
    }
    Ok(())
}
