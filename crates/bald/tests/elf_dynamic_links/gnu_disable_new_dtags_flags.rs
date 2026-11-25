#![cfg(target_os = "linux")]
//! Under `--disable-new-dtags` GNU ld writes DT_FLAGS only when the output
//! needs DF_STATIC_TLS, and then with every flag; otherwise DT_BIND_NOW and
//! DT_SYMBOLIC stand alone and the other DF_ flags are dropped. GNU-mode
//! bald wrote DT_FLAGS ORIGIN or TEXTREL anyway, and split BIND_NOW and
//! SYMBOLIC out of a static-TLS DT_FLAGS.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;

fn tags(t: &TestDir, args: &[&str]) -> Vec<String> {
    let mut all = vec!["--personality=gnu", "-shared", "--disable-new-dtags"];
    all.extend_from_slice(args);
    let image = t.link_ok(&all);
    readelf_stdout(&["-d"], &image)
        .lines()
        .filter(|line| line.contains("FLAGS") || line.contains("BIND_NOW") || line.contains("SYMBOLIC"))
        .map(|line| line.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn legacy_dtags_follow_gnu_ld() {
    if !elf_x86_64_host() {
        return;
    }
    let mut plain = TestDir::new();
    plain.compile("l.s", ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    assert_eq!(tags(&plain, &["-z", "origin"]), ["(FLAGS_1) Flags: ORIGIN"]);
    assert_eq!(tags(&plain, &["-z", "now"]), ["(BIND_NOW)", "(FLAGS_1) Flags: NOW"]);
    let mut tls = TestDir::new();
    tls.compile(
        "tr.s",
        ".globl f\nf: movq x@gottpoff(%rip), %rax\nret\n.section .tbss,\"awT\",@nobits\nx: .zero 4\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    assert_eq!(
        tags(&tls, &["-z", "now", "-Bsymbolic"]),
        ["(SYMBOLIC) 0x0", "(FLAGS) SYMBOLIC BIND_NOW STATIC_TLS", "(FLAGS_1) Flags: NOW"]
    );
}
