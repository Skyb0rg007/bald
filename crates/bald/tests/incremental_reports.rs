//! Requested reports must survive unchanged and patched links.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_elf::elf_harness::x86_64_host;

#[test]
fn icf_reports_repeat_after_unchanged_and_data_only_edits() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = [
        "--no-fork",
        "--threads=1",
        "--stats",
        "--icf=all",
        "--print-icf-sections",
    ];
    let mut expected = None;
    for value in [1, 1, 2, 2] {
        t.objects.clear();
        t.compile(
            "fold.s",
            &format!(
                ".text\n.globl _start\n_start: ret\n\
             .section .text.foo,\"ax\",@progbits\n.globl foo\nfoo: ret\n\
             .section .text.bar,\"ax\",@progbits\n.globl bar\nbar: ret\n\
             .data\n.long {value}\n"
            ),
            &[],
        );
        for _ in 0..2 {
            let (_, output) = t.link(&flags);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(
                report.contains("removing identical section"),
                "missing ICF report: {report}"
            );
            assert_eq!(expected.get_or_insert_with(|| report.clone()), &report);
            assert!(!String::from_utf8_lossy(&output.stderr).contains("null-link:"));
        }
    }
}
