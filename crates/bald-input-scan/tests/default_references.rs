use bald_elf_abi::Sym;
use bald_input_name::c_str;
use bald_input_scan::lld_reference_names;
use bald_input_storage::LinkStorage;

#[test]
fn default_suffix_is_dropped_only_for_references_without_mutating_shared_strings() {
    let mut reference: Sym = bytemuck::Zeroable::zeroed();
    reference.st_name = 1;
    let mut definition = reference;
    definition.st_shndx = 1;
    let symbols = [reference, definition];
    let strings = b"\0foo@@NOPE\0";
    let storage = LinkStorage::new();
    let (symbols, strings) = lld_reference_names(&storage, &symbols, strings);
    assert_eq!(c_str(strings, symbols[0].st_name), b"foo");
    assert_eq!(c_str(strings, symbols[1].st_name), b"foo@@NOPE");
}
