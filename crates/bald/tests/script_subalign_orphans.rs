#![cfg(target_os = "linux")]
//! Reduced exact-script differential cases: GNU 2.44 and LLD 23.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

fn link(t: &TestDir, personality: &str, script: &str, objects: &[&Path]) -> PathBuf {
    let driver = t.path(personality);
    if !driver.exists() {
        std::os::unix::fs::symlink(bald_executable(), &driver).unwrap();
    }
    let script_path = t.path("layout.ld");
    std::fs::write(&script_path, script).unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(driver).env("BALD_CACHE", "0").arg("-T").arg(script_path).args(objects).arg("-o").arg(&image),
        personality,
    );
    image
}

fn section(image: &Path, name: &str) -> (u64, u64, u64) {
    let table = readelf_stdout(&["-SW"], image);
    let fields = table
        .lines()
        .filter_map(|line| line.split_once(']').map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>()))
        .find(|fields| fields.first() == Some(&name))
        .unwrap_or_else(|| panic!("no {name}:\n{table}"));
    (
        u64::from_str_radix(fields[2], 16).unwrap(),
        u64::from_str_radix(fields[4], 16).unwrap(),
        fields.last().unwrap().parse().unwrap(),
    )
}

#[test]
fn lld_subalign_changes_selected_inputs_and_preserves_same_named_orphan_alignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let objects: Vec<_> = (0..2)
        .map(|i| {
            t.obj(
                &format!("o{i}.s"),
                &format!(
                    ".section .text.named,\"ax\",@progbits\n.p2align 6\n.globl named{i}\nnamed{i}: .fill 3,1,144\n\
                     .text\n.p2align 2\n.globl orphan{i}\norphan{i}: ret\n"
                ),
                &[],
            )
        })
        .collect();
    for personality in ["ld", "ld.lld"] {
        for subalign in [1u64, 2, 16, 4096] {
            for selected in [false, true] {
                let selector = if selected { "*(.text)" } else { "" };
                let script =
                    format!("SECTIONS {{ . = 0x10000; .text : SUBALIGN({subalign}) {{ *(.text.named) {selector} }} }}");
                let image = link(&t, personality, &script, &[&objects[0], &objects[1]]);
                let named1 = 3u64.next_multiple_of(subalign);
                let alignment = if personality == "ld.lld" && !selected { 4 } else { subalign };
                let orphan0 = (named1 + 3).next_multiple_of(alignment);
                let orphan1 = (orphan0 + 1).next_multiple_of(alignment);
                for (name, offset) in [("named0", 0), ("named1", named1), ("orphan0", orphan0), ("orphan1", orphan1)] {
                    assert_eq!(sym_addr(&image, name), 0x10000 + offset, "{personality} {script} {name}");
                }
                assert_eq!(section(&image, ".text"), (0x10000, orphan1 + 1, subalign.max(alignment)), "{script}");
            }
        }
    }
}

#[test]
fn gnu_subalign_overrides_output_align_for_initialized_and_nobits_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "data.s",
        ".section .prefix,\"a\",@progbits\n.byte 1\n\
         .section .data.x,\"aw\",@progbits\n.p2align 6\n.globl datum\ndatum: .byte 1\n\
         .section .bss.x,\"aw\",@nobits\n.p2align 6\n.globl zeros\nzeros: .zero 3\n.data\n.bss\n",
        &[],
    );
    for personality in ["ld", "ld.lld"] {
        for subalign in [1u64, 2, 16, 4096] {
            let script = format!(
                "SECTIONS {{ . = 0x10000; .prefix : {{ *(.prefix) }} \
                 .data : ALIGN(256) SUBALIGN({subalign}) {{ *(.data.x) }} \
                 .bss : ALIGN(256) SUBALIGN({subalign}) {{ *(.bss.x) }} }}"
            );
            let image = link(&t, personality, &script, &[&object]);
            let alignment = if personality == "ld.lld" { subalign.max(256) } else { subalign };
            let data = 0x10001u64.next_multiple_of(alignment);
            let bss = (data + 1).next_multiple_of(alignment);
            // The explicit empty .data/.bss inputs make both assemblers keep
            // them: GNU applies SUBALIGN, while LLD keeps native alignment.
            let sizes = if personality == "ld" {
                (1u64.next_multiple_of(subalign), 3u64.next_multiple_of(subalign))
            } else {
                (1, 3)
            };
            assert_eq!(section(&image, ".data"), (data, sizes.0, alignment), "{personality} {script}");
            assert_eq!(section(&image, ".bss"), (bss, sizes.1, alignment), "{personality} {script}");
            assert_eq!(sym_addr(&image, "datum"), data);
            assert_eq!(sym_addr(&image, "zeros"), bss);
        }
    }
}

#[test]
fn fixed_address_keeps_declared_start_alignment_separate_from_input_subalign() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object =
        t.obj("fixed.s", ".section .data.x,\"aw\",@progbits\n.p2align 6\n.globl datum\ndatum: .byte 1\n.data\n", &[]);
    for (header, cases) in [
        ("ALIGN(256) SUBALIGN(16)", [("ld", (0x10100, 16, 16), 0x10100), ("ld.lld", (0x10003, 14, 256), 0x10010)]),
        ("", [("ld", (0x10003, 62, 1), 0x10040), ("ld.lld", (0x10003, 62, 64), 0x10040)]),
        ("SUBALIGN(16)", [("ld", (0x10003, 29, 1), 0x10010), ("ld.lld", (0x10003, 14, 16), 0x10010)]),
    ] {
        let script = format!("SECTIONS {{ .data 0x10003 : {header} {{ *(.data.x) }} }}");
        for (personality, expected, datum) in cases {
            let image = link(&t, personality, &script, &[&object]);
            assert_eq!(section(&image, ".data"), expected, "{personality} {header}");
            assert_eq!(sym_addr(&image, "datum"), datum, "{personality} {header}");
        }
    }
}
