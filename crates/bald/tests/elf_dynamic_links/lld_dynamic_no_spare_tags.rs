#![cfg(target_os = "linux")]
//! LLD writes `.dynamic` with no spare DT_NULL entries; GNU ld adds five.
//! GNU ld accepts an explicit count with `--spare-dynamic-tags`.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

fn dynamic_size(t: &TestDir, args: &[&str]) -> u64 {
    let exe = t.link_ok(args);
    let sections = readelf_stdout(&["-SW"], &exe);
    let line = sections.lines().find(|line| line.contains(" .dynamic ")).unwrap_or_else(|| panic!("{sections}"));
    u64::from_str_radix(line.split_whitespace().skip_while(|f| *f != ".dynamic").nth(4).unwrap(), 16).unwrap()
}

#[test]
fn only_gnu_mode_pads_dynamic() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let lld = dynamic_size(&t, &["-flavor", "ld.lld", "-pie"]);
    let gnu = dynamic_size(&t, &["-flavor", "ld.bfd", "-pie"]);
    assert_eq!(gnu, lld + 5 * 16);
    assert_eq!(dynamic_size(&t, &["-flavor", "ld.bfd", "-pie", "--spare-dynamic-tags=3"]), lld + 3 * 16);
}
