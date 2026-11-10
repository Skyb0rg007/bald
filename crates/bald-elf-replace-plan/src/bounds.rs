//! A discontiguous re-placement cannot extend the original image bounds.
use crate::{Old, Plan};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS};

pub(super) fn bound(name: &[u8]) -> Option<bool> {
    match name {
        b"__data_start" | b"_edata" | b"edata" | b"__bss_start" | b"_end" | b"end" => Some(false),
        b"etext" | b"_etext" | b"__etext" => Some(true),
        _ => None,
    }
}

/// Called lazily, only when a live relocation actually observes these bounds.
/// Pinned data in its original storage and edits containing only code remain
/// patchable; appended initialized data and BSS cannot share disjoint original
/// ranges with their retained counterparts.
pub(super) fn escaped(image: &Image<'_>, objects: &[(&Object<'_>, &Old)], plan: &Plan, text: bool) -> bool {
    // A previous bound-free patch can have moved storage before this edit
    // first reads the bounds. Its appended section is outside the old ranges.
    let added = if text { b".bald.text".as_slice() } else { b".bald.data" };
    if image.elf.find(added).is_some_and(|i| image.elf.sections[i].size != 0) {
        return true;
    }
    let flag = if text { SHF_EXECINSTR } else { SHF_WRITE };
    let mask = SHF_ALLOC | flag | SHF_TLS;
    objects.iter().zip(&plan.objects).any(|((object, _), laid)| {
        object.elf.sections.iter().enumerate().any(|(i, section)| {
            if !laid.live[i] || section.size == 0 || section.flags & mask != SHF_ALLOC | flag {
                return false;
            }
            let Some(address) = laid.address[i] else { return false };
            let zeroed = section.kind == SHT_NOBITS || object.section_name(i).starts_with(b".bss");
            !image.elf.sections.iter().any(|old| {
                old.flags & mask == SHF_ALLOC | flag
                    && (text || (old.kind == SHT_NOBITS) == zeroed)
                    && old.addr <= address
                    && address.checked_add(section.size).is_some_and(|end| end <= old.addr.saturating_add(old.size))
            })
        })
    })
}
