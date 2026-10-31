use bald_script_targets::select_format as script_target;

#[test]
fn three_name_output_format_picks_by_endianness() {
    let arm64 = "elf64-littleaarch64,elf64-bigaarch64,elf64-littleaarch64";
    assert_eq!(script_target("default,big,little", None), "default");
    assert_eq!(script_target(arm64, Some(true)), "elf64-bigaarch64");
    assert_eq!(script_target(arm64, Some(false)), "elf64-littleaarch64");
    assert_eq!(script_target("elf64-x86-64", None), "elf64-x86-64");
}

#[test]
fn lld_freebsd_suffix_is_target_independent() {
    use bald_elf_types::Arch;
    use bald_script_targets::{canonical_format, format_matches};
    for arch in [
        Arch::X86_64,
        Arch::X86,
        Arch::Aarch64,
        Arch::Arm,
        Arch::Riscv64,
        Arch::Ppc32,
        Arch::Ppc64,
        Arch::Sparc64,
    ] {
        assert_eq!(
            format_matches(&format!("{}-freebsd", canonical_format(arch)), arch, true),
            Some(true)
        );
    }
    assert_eq!(
        format_matches("elf64-aarch64-freebsd", Arch::Aarch64, true),
        Some(true)
    );
    assert_eq!(format_matches("elf64-aarch64", Arch::Aarch64, false), None);
}
