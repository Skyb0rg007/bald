#![cfg(target_os = "linux")]
//! GNU ld runs an assignment that reads its own name only in its final
//! phase, and reports the name undefined there unless an input or another
//! statement defines it. bald read the value the assignment gave itself
//! in an earlier pass and silently defined the name as 0.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

#[test]
fn an_assignment_reading_only_itself_is_undefined() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("e.s", ".globl _start\n_start: ret\n.data\n.quad sym1\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let script = t.path("s.t");
    for (text, value) in [
        ("sym1 = sym1;\n", None),
        ("sym1 = sym1 + 0;\n", None),
        ("sym1 = sym1 + 1;\nsym1 = 5;\n", Some(5)),
        ("sym1 = DEFINED(sym1) ? sym1 : 7;\n", Some(7)),
    ] {
        std::fs::write(&script, text).unwrap();
        let (exe, output) = t.link(&["--personality=gnu", script.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        match value {
            None => {
                assert!(!output.status.success(), "{text}");
                assert!(stderr.contains("undefined symbol `sym1`"), "{text}: {stderr}");
            }
            Some(value) => {
                assert!(output.status.success(), "{text}: {stderr}");
                let symbols = readelf_stdout(&["-sW"], &exe);
                let line = symbols.lines().find(|line| line.ends_with(" sym1")).unwrap();
                assert_eq!(u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap(), value, "{text}");
            }
        }
    }
    for args in [&["--defsym=sym1=sym1+0"][..], &["--defsym=sym1=sym1", "--defsym=sym2=1"]] {
        let mut link = vec!["--personality=gnu"];
        link.extend_from_slice(args);
        let (_, output) = t.link(&link);
        assert!(!output.status.success(), "{args:?}");
    }
}
