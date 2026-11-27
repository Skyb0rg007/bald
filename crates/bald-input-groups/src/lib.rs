//! Section groups: their copied sizes, and the `SHT_GROUP` shapes lld rejects. lld reads a group as an array of
//! 4-byte words, so another entry size or a partial word fails, and then
//! requires a flag word of 0 or `GRP_COMDAT` with members after it.
#![forbid(clippy::pub_use)]
use bald_elf_abi::Shdr;
use bald_input_storage::LinkStorage;
use bald_input_types::{COMDAT_BYTES_UNKNOWN, ComdatGroup};
use bald_section_class::SectionClass;

/// Check group `index` of `name`, with these `(sh_entsize, sh_size)` and its
/// first word, as lld does.
#[inline]
pub fn check(name: &str, index: usize, (entsize, size): (u64, u64), flags: Option<u32>) -> anyhow::Result<()> {
    let error = |text: String| Err(bald_error::message(bald_error_core::ErrorKind::MalformedInput, text).into());
    if entsize != 4 {
        return error(format!("{name}: section [index {index}] has invalid sh_entsize: expected 4, but got {entsize}"));
    }
    if size % 4 != 0 {
        return error(format!(
            "{name}: section [index {index}] has an invalid sh_size ({size}) which is not a multiple of its sh_entsize (4)"
        ));
    }
    match flags {
        None => error(format!("{name}: empty SHT_GROUP")),
        Some(0 | bald_elf_types::GRP_COMDAT) => Ok(()),
        Some(_) => error(format!("{name}: unsupported SHT_GROUP format")),
    }
}

/// Copy group-member bytes for post-dedup live-size estimates without rereading losing headers.
/// Repeated members make the file estimate unknown, since a mask counts each section once.
pub fn comdat_group_bytes<'link>(
    storage: &'link LinkStorage,
    sections: &[Shdr],
    classes: &[SectionClass],
    groups: &[ComdatGroup<'_>],
) -> &'link [u32] {
    if groups.is_empty() {
        return &[];
    }
    let bytes = storage.with_arena(|arena| arena.slice(groups.len(), COMDAT_BYTES_UNKNOWN));
    let mut seen = vec![0u64; sections.len().div_ceil(64)];
    for (slot, group) in bytes.iter_mut().zip(groups) {
        let mut total = 0u64;
        for member in group.members {
            let index = member.index();
            // Parse validated member indices against the section table.
            let (word, bit) = (index / 64, 1u64 << (index % 64));
            if seen[word] & bit != 0 {
                bytes.fill(COMDAT_BYTES_UNKNOWN);
                return bytes;
            }
            seen[word] |= bit;
            if classes[index].copied() {
                total = total.saturating_add(sections[index].sh_size);
            }
        }
        match u32::try_from(total) {
            Ok(total) if total != COMDAT_BYTES_UNKNOWN => *slot = total,
            _ => {
                bytes.fill(COMDAT_BYTES_UNKNOWN);
                return bytes;
            }
        }
    }
    bytes
}
