use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_INIT_ARRAY};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_symbol_range::lld_end_section;

fn section(name: &[u8]) -> OutputSection {
    OutputSection {
        offset: FileOffset::new(0x1000),
        inputs: Default::default(),
        ..bald_test_support_output_section::section(name, SHF_ALLOC | SHF_WRITE, SHT_INIT_ARRAY, 8, 8, 0x1000)
    }
}

/// LLD 23 links `ld.lld -s a.o` (also `-pie -s`, `-shared -s`,
/// and `clang/gcc -fuse-ld=lld -static -s`, whose glibc start-up names
/// `__init_array_end`) and the program runs.
#[test]
fn lld_end_section_without_a_symbol_table_has_no_index() {
    let outsecs = vec![section(b".init_array")];
    let order = vec![OutputSectionId::from_usize_unchecked(0)];
    for name in [b"__init_array_end".as_slice(), b"_edata", b"_end"] {
        assert_eq!(lld_end_section(name, &outsecs, &order, &[]), None);
        assert_eq!(lld_end_section(name, &outsecs, &order, &[5]), Some(5));
    }
}

#[test]
fn lld_end_keeps_an_empty_trailing_marker_as_owner_after_a_segment_gap() {
    use bald_elf_types::{SHF_TLS, SHT_NOBITS, SHT_PROGBITS};
    let mut sections = vec![section(b".bss"), section(b".image_end"), section(b".tbss"), section(b".comment")];
    sections[0].sh_type = SHT_NOBITS;
    sections[1].sh_type = SHT_PROGBITS;
    sections[1].addr = 0x3000;
    sections[1].size = 0;
    sections[2].flags |= SHF_TLS;
    sections[2].sh_type = SHT_NOBITS;
    sections[3].flags = 0;
    let order: Vec<_> = (0..4).map(OutputSectionId::from_usize_unchecked).collect();
    for name in [b"_end".as_slice(), b"end"] {
        assert_eq!(lld_end_section(name, &sections, &order, &[5, 6, 7, 8]), Some(6));
        assert_eq!(lld_end_section(name, &sections, &order, &[]), None);
    }
}
