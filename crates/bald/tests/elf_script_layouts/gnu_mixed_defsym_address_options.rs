#![cfg(target_os = "linux")]
//! A numeric `--defsym` beside an expression one makes bald replay every
//! defsym as a script command, in a layout it builds after the address
//! options were applied. That layout lacked them: `SEGMENT_START` ignored
//! `-Ttext-segment`/`-Tbss`, and `CONSTANT(COMMONPAGESIZE)` ignored
//! `-z common-page-size`.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn ordered_defsyms_see_the_address_options() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("e.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    for (option, expression, expected) in [
        ("-Ttext-segment=0x500000", "SEGMENT_START(\"text-segment\",0x1000)", 0x500000u64),
        ("-Tbss=0x900000", "SEGMENT_START(\"bss\",0x1000)", 0x900000),
        ("-zcommon-page-size=0x2000", "CONSTANT(COMMONPAGESIZE)", 0x2000),
    ] {
        let defsym = format!("--defsym=sym1={expression}");
        for extra in [&[][..], &["--defsym=sym2=1"]] {
            let mut args = vec!["--personality=gnu", option, defsym.as_str()];
            args.extend_from_slice(extra);
            let exe = t.link_ok(&args);
            let symbols = readelf_stdout(&["-sW"], &exe);
            let line = symbols.lines().find(|line| line.ends_with(" sym1")).unwrap_or_else(|| panic!("{symbols}"));
            let value = u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap();
            assert_eq!(value, expected, "{args:?}");
        }
    }
}
