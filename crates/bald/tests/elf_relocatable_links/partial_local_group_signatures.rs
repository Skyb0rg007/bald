#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::{bald_bfd_executable, wait_child};
use std::fmt::Write;
use std::process::Command;
use std::time::Duration;

#[test]
fn partial_link_with_many_sections_and_locals() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler unavailable");
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::new();
    for i in 0..100_000 {
        writeln!(source, ".section .data.part{i},\"aw\",@progbits\nlocal_{i}: .byte 1").unwrap();
    }
    let object = t.compile("many.s", &source, &[]);
    let partial = t.path("partial.o");
    let mut child = Command::new(bald_bfd_executable())
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "--threads=1", "-r"])
        .arg(object)
        .arg("-o")
        .arg(&partial)
        .spawn()
        .unwrap();
    // A generous ceiling catches the former minute-long quadratic scan.
    let status = wait_child(&mut child, Duration::from_secs(30)).expect("partial link exceeded 30 seconds");
    assert!(status.success());
    let symbols = readelf_stdout(&["-sW"], &partial);
    assert_eq!(symbols.lines().filter(|line| line.contains(" local_")).count(), 100_000);
}

#[test]
fn partial_link_filters_only_discarded_local_group_signatures() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler unavailable");
        return;
    }
    let mut t = TestDir::new();
    // Both groups use the same local COMDAT signature; only one survives.
    for (file, signature) in [("a.s", "a"), ("b.s", "b")] {
        t.compile(
            file,
            &format!(
                ".local sig\n\
                 .section .text.member,\"axG\",@progbits,sig,comdat\n\
                 sig: .byte 0\n\
                 .text\n.local ordinary_{signature}\nordinary_{signature}: .byte 1\n"
            ),
            &[],
        );
    }
    for flags in [vec!["-r"], vec!["-r", "--force-group-allocation"]] {
        let partial = t.link_ok(&flags);
        let symbols = readelf_stdout(&["-sW"], &partial);
        let signatures = symbols.lines().filter(|line| line.contains("LOCAL") && line.ends_with(" sig")).count();
        assert_eq!(signatures, usize::from(flags.len() == 1), "{flags:?}: {symbols}");
        for name in ["ordinary_a", "ordinary_b"] {
            assert!(symbols.lines().any(|line| line.ends_with(name)), "{flags:?}: {symbols}");
        }
    }
}
