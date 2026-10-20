use bald_test_support_elf::elf_metadata::comparable_program_headers;

#[test]
fn gnu_and_llvm_riscv_attribute_headers_have_the_same_comparable_shape() {
    let common = "  PHDR 0x000034 0x00010034 0x00010034 0x000e0 0x000e0 R 0x4\n  LOAD 0x000000 0x00010000 0x00010000 0x00100 0x00100 R E 0x1000\n  GNU_STACK 0x000000 0x00000000 0x00000000 0x00000 0x00000 RW 0x10\n";
    let gnu = format!(
        "{common}  RISCV_ATTRIBUTES 0x000100 0x00000000 0x00000000 0x0003b 0x00000 R 0x1\n"
    );
    let llvm =
        format!("{common}  ATTRIBUTES 0x000100 0x00000000 0x00000000 0x0003b 0x00000 R 0x1\n");
    let expected: Vec<_> = comparable_program_headers(common).collect();
    assert_eq!(
        expected.iter().map(|row| row[0]).collect::<Vec<_>>(),
        ["PHDR", "GNU_STACK"]
    );
    assert_eq!(
        comparable_program_headers(&gnu).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        comparable_program_headers(&llvm).collect::<Vec<_>>(),
        expected
    );
}
