use bald_elf_abi::Shdr;
use bald_input_storage::LinkStorage;
pub(crate) fn normalize<'a>(storage: &'a LinkStorage, sections: &'a [Shdr]) -> &'a [Shdr] {
    // BFD derives alignment from the lowest set bit. Copy headers only for
    // exceptional GNU inputs; ordinary objects continue borrowing the table.
    if !storage.lld_input_validation()
        && sections
            .iter()
            .any(|s| s.sh_addralign != 0 && !s.sh_addralign.is_power_of_two())
    {
        let normalized = storage.with_arena(|arena| arena.slice(sections.len(), sections[0]));
        normalized.copy_from_slice(sections);
        for header in normalized.iter_mut() {
            header.sh_addralign &= header.sh_addralign.wrapping_neg();
        }
        &*normalized
    } else {
        sections
    }
}
