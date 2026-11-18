#![cfg(target_os = "linux")]
//! In LLD mode each data-only script description looked for its nearest
//! earlier description by scanning every output section, so a script with
//! N such descriptions took O(N^2): 20,000 of them took about 40 seconds
//! where ld.lld takes a fraction of one. The search now walks the
//! descriptions in command order from the section's own position.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::time::{Duration, Instant};

#[test]
fn twenty_thousand_data_only_descriptions_link_quickly() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("t.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let mut script = String::from("SECTIONS { .text : { *(.text*) }");
    for index in 0..20_000 {
        script.push_str(&format!(" .s{index} : {{ BYTE(1) }}"));
    }
    script.push_str(" }");
    let path = t.path("many.ld");
    std::fs::write(&path, script).unwrap();
    let start = Instant::now();
    let image = t.link_ok(&["--personality=lld", "-T", path.to_str().unwrap()]);
    // Debug builds now take about half a second; the quadratic walk took 40.
    assert!(start.elapsed() < Duration::from_secs(15), "{:?}", start.elapsed());
    let sections = bald_test_support_base::elf_tools::readelf_stdout(&["-SW"], &image);
    assert!(sections.contains(" .s19999 "), "{sections}");
}
