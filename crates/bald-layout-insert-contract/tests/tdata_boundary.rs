use bald_layout_insert_contract::{DATA_START_ORDER, inserted_position};
use bald_script_decls::Insert;
use bald_script_sections::{Command, Sections};

#[test]
fn before_tdata_skips_only_absent_writable_unwind_descriptions() {
    let script = Sections::from_parsed(
        vec![Command::Discard(vec![])],
        vec![],
        vec![Insert {
            start: 0,
            end: 1,
            after: false,
            section: ".tdata".into(),
        }],
        vec![],
        vec![],
        vec![],
    );
    assert_eq!(
        inserted_position(&script, 0, |_| None),
        Some((DATA_START_ORDER - 1, true))
    );
    assert_eq!(
        inserted_position(&script, 0, |name| (name == b".eh_frame")
            .then_some(DATA_START_ORDER)),
        Some((DATA_START_ORDER, true))
    );
}

#[test]
fn ppc32_always_creates_glink_and_got2_anchors() {
    use bald_elf_types::Arch;
    use bald_layout_insert_contract::lld_synthetic;
    for anchor in [b".glink".as_slice(), b".got2"] {
        assert!(lld_synthetic(Arch::Ppc32, anchor));
        assert!(!lld_synthetic(Arch::X86_64, anchor));
    }
}

#[test]
fn lld_always_created_anchors() {
    use bald_elf_types::Arch;
    use bald_layout_insert_contract::{lld_synthetic, lld_synthetic_header};
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        for name in [
            b".bss.rel.ro".as_slice(),
            b".gnu.version",
            b".gnu.version_r",
        ] {
            assert!(lld_synthetic(arch, name));
        }
    }
    let (_, flags, kind) = lld_synthetic_header(b".bss.rel.ro", false);
    assert_eq!(flags, 3);
    assert_eq!(kind, bald_elf_types::SHT_NOBITS);
}
