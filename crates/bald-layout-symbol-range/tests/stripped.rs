use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_INIT_ARRAY};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_symbol_range::lld_end_section;

fn section(name: &[u8]) -> OutputSection {
    OutputSection {
        name: name.into(),
        flags: SHF_ALLOC | SHF_WRITE,
        sh_type: SHT_INIT_ARRAY,
        size: 8,
        align: 8,
        addr: 0x1000,
        lma: Lma::new(0x1000),
        offset: FileOffset::new(0x1000),
        rank: 0,
        script_command: None,
        entsize: 0,
        mbind_node: 0,
        inputs: Default::default(),
        script_name_primary: true,
        backend_metadata: Default::default(),
        script_input_policy: Default::default(),
    }
}

/// Severity: crash (ld.lld-mode `-s` link panics: index out of bounds).
/// Reference: LLD 23 links `ld.lld -s a.o` (also `-pie -s`, `-shared -s`,
/// and `clang/gcc -fuse-ld=lld -static -s`, whose glibc start-up names
/// `__init_array_end`) and the program runs.
/// Repro: an output with `.init_array` and a reference to
/// `__init_array_end`; with `-s` no `.symtab` is written, so the
/// section-index table passed here is empty.
/// Offender: crates/bald-layout-symbol-range/src/lib.rs `lld_end_section`
/// indexed `indices[id]` unconditionally (A34-FIXREGRESS9-01; e2e repro
/// `crates/bald/tests/elf_options_output/strip_all_init_array_end.rs`).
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
