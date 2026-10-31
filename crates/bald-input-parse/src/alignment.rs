use bald_elf_abi::Shdr;
use bald_input_storage::LinkStorage;
/// Cold BFD alignment repair; ordinary inputs use only the fused validation walk.
pub(crate) fn normalize<'a>(storage: &'a LinkStorage, sections: &'a [Shdr]) -> &'a [Shdr] {
    let normalized = storage.with_arena(|arena| arena.slice(sections.len(), sections[0]));
    normalized.copy_from_slice(sections);
    for header in normalized.iter_mut() {
        header.sh_addralign &= header.sh_addralign.wrapping_neg();
    }
    normalized
}
