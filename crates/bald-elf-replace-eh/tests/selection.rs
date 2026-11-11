use bald_elf_replace_eh::select;
use bald_elf_replace_elf::Rela;

/// RISC-V gives a range as one label added to the field and another
/// subtracted from it: a selected record keeps both relocations, in the
/// table's order, with the one of its initial location.
#[test]
fn a_field_keeps_each_of_its_relocations_in_the_tables_order() {
    // A CIE whose FDEs' addresses are PC-relative words, and one FDE.
    let mut data = vec![16, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 1, 1, 0x1b, 0, 0, 0];
    data.extend_from_slice(&[16, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let rela = |offset, sym, kind| Rela { offset, sym, kind, addend: 0 };
    // R_RISCV_ADD32 and R_RISCV_SUB32 on the range, R_RISCV_32_PCREL on
    // the initial location, and a relocation that relocates nothing.
    let relocations = [rela(32, 2, 35), rela(32, 1, 39), rela(28, 1, 57), rela(36, 0, 0)];
    let selected = select(&data, &relocations, &|_| Some(7), &|section| section == 7, true).unwrap();
    assert_eq!(selected.bytes, data);
    assert_eq!(selected.relocations, [rela(28, 1, 57), rela(32, 2, 35), rela(32, 1, 39)]);
    assert_eq!(selected.functions, [7]);
    // Nothing of a function that is not live is kept.
    let dead = select(&data, &relocations, &|_| Some(7), &|_| false, true).unwrap();
    assert!(dead.bytes.is_empty() && dead.relocations.is_empty());
}
