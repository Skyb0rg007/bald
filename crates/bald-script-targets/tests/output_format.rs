use bald_script_targets::select_format as script_target;

#[test]
fn three_name_output_format_picks_by_endianness() {
    let arm64 = "elf64-littleaarch64,elf64-bigaarch64,elf64-littleaarch64";
    assert_eq!(script_target("default,big,little", None), "default");
    assert_eq!(script_target(arm64, Some(true)), "elf64-bigaarch64");
    assert_eq!(script_target(arm64, Some(false)), "elf64-littleaarch64");
    assert_eq!(script_target("elf64-x86-64", None), "elf64-x86-64");
}
