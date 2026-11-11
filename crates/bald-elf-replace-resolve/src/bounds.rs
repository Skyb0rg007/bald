//! A discontiguous re-placement cannot extend the original data/BSS bounds.
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan};
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS};

pub(super) fn data_bound(name: &[u8]) -> bool {
    // The last three are a RISC-V link's.
    matches!(
        name,
        b"__data_start"
            | b"_edata"
            | b"edata"
            | b"__bss_start"
            | b"_end"
            | b"end"
            | b"__DATA_BEGIN__"
            | b"__SDATA_BEGIN__"
            | b"__BSS_END__"
    )
}

/// Called lazily, only when a live relocation actually observes a data bound.
/// Pinned data in its original storage and edits containing only code remain
/// patchable; appended initialized data and BSS cannot share disjoint original
/// ranges with their retained counterparts.
pub(super) fn escaped(image: &Image<'_>, objects: &[(&Object<'_>, &Old)], plan: &Plan) -> bool {
    // A previous bound-free patch can have moved storage before this edit
    // first reads the bounds. Its appended section is outside the old ranges.
    if image.elf.find(b".bald.data").is_some_and(|i| image.elf.sections[i].size != 0) {
        return true;
    }
    objects.iter().zip(&plan.objects).any(|((object, _), laid)| {
        object.elf.sections.iter().enumerate().any(|(i, section)| {
            if !laid.live[i]
                || section.size == 0
                || section.flags & (SHF_ALLOC | SHF_WRITE | SHF_TLS) != SHF_ALLOC | SHF_WRITE
            {
                return false;
            }
            let Some(address) = laid.address[i] else { return false };
            let zeroed = section.kind == SHT_NOBITS || object.section_name(i).starts_with(b".bss");
            !image.elf.sections.iter().any(|old| {
                old.flags & (SHF_ALLOC | SHF_WRITE | SHF_TLS) == SHF_ALLOC | SHF_WRITE
                    && (old.kind == SHT_NOBITS) == zeroed
                    && old.addr <= address
                    && address.checked_add(section.size).is_some_and(|end| end <= old.addr.saturating_add(old.size))
            })
        })
    })
}
