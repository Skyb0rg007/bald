#![cfg(target_os = "linux")]
//! `--print-gc-sections` with collected commons. GNU ld writes its report
//! to stderr, naming a file's `COMMON` after that file's sections; lld
//! writes to stdout, naming each collected common as `file:(COMMON)`
//! before every section. bald wrote GNU's lines to stdout with every
//! `COMMON` last, and appended GNU-format `COMMON` lines in LLD mode.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

fn report(t: &TestDir, personality: &str) -> (String, String) {
    let (_, output) = t.link(&[personality, "--gc-sections", "--print-gc-sections", "-e", "main"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let strip = |text: &[u8]| {
        String::from_utf8_lossy(text).replace(&format!("{}/", t.path("x").parent().unwrap().display()), "")
    };
    (strip(&output.stdout), strip(&output.stderr))
}

#[test]
fn commons_are_reported_where_each_linker_reports_them() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("m.s", ".comm c1,4,4\n.globl main\nmain: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    t.compile(
        "n.s",
        ".comm unused,4,4\n.section .rodata.x,\"a\"\n.long 1\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let (stdout, stderr) = report(&t, "--personality=gnu");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        "bald: removing unused section 'COMMON' in file 'm.o'\n\
         bald: removing unused section '.rodata.x' in file 'n.o'\n\
         bald: removing unused section 'COMMON' in file 'n.o'\n"
    );
    let (stdout, _) = report(&t, "--personality=lld");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[..2], ["removing unused section m.o:(COMMON)", "removing unused section n.o:(COMMON)"]);
    assert!(lines[2..].iter().all(|line| !line.contains("COMMON")), "{stdout}");
}
