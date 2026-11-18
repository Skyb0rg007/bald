#![cfg(target_os = "linux")]
//! `--verbose` names each file the link tries to open. bald loaded inputs
//! in parallel and printed the lines as each thread got there, so two
//! identical links printed them in different orders. A verbose link now
//! loads its inputs in order, as GNU ld does.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn verbose_reports_are_identical_across_links() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for index in 0..8 {
        t.compile(
            &format!("t{index}.s"),
            &format!(".globl f{index}\nf{index}: ret\n.section .note.GNU-stack,\"\",@progbits\n"),
            &[],
        );
    }
    t.compile("main.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let missing: Vec<String> = (0..12).map(|i| format!("-L{}", t.path(&format!("missing{i}")).display())).collect();
    let mut args = vec!["--personality=gnu", "--verbose", "-lnosuchlibrary", "--unresolved-symbols=ignore-all"];
    args.extend(missing.iter().map(String::as_str));
    let report = || {
        let (_, output) = t.link(&args);
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| line.contains("attempt to open"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let first = report();
    assert!(first.len() > 8, "{first:?}");
    for _ in 0..5 {
        assert_eq!(report(), first);
    }
}
