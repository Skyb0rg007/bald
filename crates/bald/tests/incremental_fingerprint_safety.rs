//! Cache proofs must observe both transformed bytes and linker-read metadata.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};
use std::process::Command;

const FLAGS: &[&str] = &["--no-fork", "--stats", "--incremental", "--eh-frame-hdr"];
const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

fn agrees_with_scratch(t: &TestDir, flags: &[&str], exit: Option<i32>) {
    let (image, output) = t.link(flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some(exit) = exit {
        assert_eq!(run(&image).status.code(), Some(exit));
    }
    assert!(
        std::fs::read(image).unwrap() == link_image(t, "scratch", flags, UNCACHED),
        "cached output differs from a scratch link: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (_, output) = t.link(flags);
    assert_verdict(&output, "null");
}

#[test]
fn paired_high_bit_edits_inside_a_relocation_window_are_not_lost() {
    if !x86_64_host() {
        return;
    }
    for incremental in [false, true] {
        let flags = if incremental { FLAGS } else { &FLAGS[..2] };
        let mut t = TestDir::new();
        let source = |bit| {
            format!(
                ".text\n.globl _start\n_start: mov words(%rip),%rdi; shr $63,%rdi; mov $60,%eax; syscall\n\
             .data\n.globl words\nwords: .quad {bit}+1; .quad _start; .quad {bit}+2\n"
            )
        };
        t.compile("a.s", &source(0u64), &[]);
        agrees_with_scratch(&t, flags, Some(0));
        // The relocation at +8 protects [0,24). Two flips of word bit 63
        // cancelled in the old multiply/xor window hash, losing both edits.
        for bit in [1u64 << 63, 0, 1u64 << 63] {
            t.objects.pop();
            t.compile("a.s", &source(bit), &[]);
            agrees_with_scratch(&t, flags, Some((bit >> 63) as i32));
        }
    }
}

#[test]
fn paired_absolute_symbol_edits_relocate_other_objects() {
    if !x86_64_host() {
        return;
    }
    for archive in [false, true] {
        let mut t = TestDir::new();
        t.compile("start.s", ".text\n.globl _start\n_start: mov pointers(%rip),%rdi; shr $62,%rdi; mov $60,%eax; syscall\n.data\npointers: .quad foo,bar\n", &[]);
        for (step, bit) in [0u64, 1 << 62, 0, 1 << 62].into_iter().enumerate() {
            if step != 0 {
                t.objects.pop();
            }
            let object = t.compile(
                "defs.s",
                &format!(".globl foo,bar\n.set foo,{}\n.set bar,{}\n", bit, bit + 1),
                &[],
            );
            if archive {
                t.objects.pop();
                t.archive("libdefs.a", &[&object], "rcs");
            }
            agrees_with_scratch(&t, FLAGS, Some((bit >> 62) as i32));
        }
    }
}

#[test]
fn suffixed_eh_frame_edits_rebuild_unwind_records() {
    if !x86_64_host() {
        return;
    }
    for incremental in [false, true] {
        let flags = if incremental { FLAGS } else { &FLAGS[..2] };
        let mut t = TestDir::new();
        for (step, offset) in [8, 16, 8, 16].into_iter().enumerate() {
            if step != 0 {
                t.objects.pop();
            }
            let object = t.compile("a.s", &format!(
                ".text\n.globl _start\n_start:\n.cfi_startproc\n.cfi_def_cfa_offset {offset}\nmov $60,%eax; xor %edi,%edi; syscall\n.cfi_endproc\n"
            ), &[]);
            output_ok(
                Command::new("objcopy")
                    .args(["--rename-section", ".eh_frame=.eh_frame.foo"])
                    .arg(object),
                "rename unwind section",
            );
            agrees_with_scratch(&t, flags, Some(0));
        }
    }
}

#[test]
fn changed_gnu_warning_sections_report_current_messages() {
    if !x86_64_host() {
        return;
    }
    let source = |message, value| {
        format!(
            ".text\n.globl foo\nfoo: mov ${value},%eax; ret\n.section .gnu.warning.foo\n.asciz \"{message}\"\n"
        )
    };
    for incremental in [false, true] {
        let flags = if incremental { FLAGS } else { &FLAGS[..2] };
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            ".text\n.globl _start\n_start: call foo; mov $60,%eax; xor %edi,%edi; syscall\n",
            &[],
        );
        for (step, message) in ["old warning", "new warning", "old warning"]
            .into_iter()
            .enumerate()
        {
            if step != 0 {
                t.objects.pop();
            }
            t.compile("defs.s", &source(message, 0), &[]);
            let (_, output) = t.link(flags);
            assert!(output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(message), "{stderr}");
            let other = if message == "old warning" {
                "new warning"
            } else {
                "old warning"
            };
            assert!(!stderr.contains(other), "{stderr}");
            agrees_with_scratch(&t, flags, Some(0));
            let (_, output) = t.link(flags);
            assert_verdict(&output, "null");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "unchanged relink lost its GNU warning"
            );
            t.objects.pop();
            t.compile("defs.s", &source(message, 1), &[]);
            let (_, output) = t.link(flags);
            assert_verdict(&output, "patch");
            assert!(String::from_utf8_lossy(&output.stderr).contains(message));
            agrees_with_scratch(&t, flags, Some(0));
        }
    }
}
