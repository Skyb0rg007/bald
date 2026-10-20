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

#[test]
fn selecting_another_section_name_table_replans_the_output() {
    if !x86_64_host() {
        return;
    }
    for incremental in [false, true] {
        let flags = if incremental { FLAGS } else { &FLAGS[..2] };
        let mut t = TestDir::new();
        let object = t.compile(
            "names.s",
            ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
             .section .alternate,\"\"\n.space 256\n",
            &[],
        );
        let mut bytes = std::fs::read(&object).unwrap();
        let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
        let original = u16::from_le_bytes(bytes[62..64].try_into().unwrap());
        let strings = view.section(original as usize).unwrap();
        let names = bytes[strings.file_range(bytes.len()).unwrap()].to_vec();
        let alternate = (0..view.section_count())
            .find(|&i| view.section_name(view.section(i).unwrap()) == Some(b".alternate"))
            .unwrap();
        let destination = view
            .section(alternate)
            .unwrap()
            .file_range(bytes.len())
            .unwrap()
            .start;
        let table = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        bytes[table + alternate * 64 + 4..table + alternate * 64 + 8]
            .copy_from_slice(&bald_elf_types::SHT_STRTAB.to_le_bytes());
        bytes[destination..destination + names.len()].copy_from_slice(&names);
        let text = names
            .windows(6)
            .position(|name| name == b".text\0")
            .unwrap();
        bytes[destination + text..destination + text + 6].copy_from_slice(b".fini\0");
        std::fs::write(&object, &bytes).unwrap();
        agrees_with_scratch(&t, flags, Some(0));
        // Only the ELF header changes; all section headers and bodies remain
        // byte-identical, but .text now means .fini to the full linker.
        for index in [alternate as u16, original, alternate as u16] {
            bytes[62..64].copy_from_slice(&index.to_le_bytes());
            std::fs::write(&object, &bytes).unwrap();
            agrees_with_scratch(&t, flags, Some(0));
        }
    }
}

#[test]
fn oversized_changed_inputs_keep_full_link_fallback_and_current_code() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "large.s",
        ".text\n.globl _start\n_start: mov $0,%edi; mov $60,%eax; syscall\n\
        .section .debug_payload,\"\",@progbits\n.zero 67108865\n",
        &[],
    );
    let flags = ["--no-fork", "--stats", "--incremental", "--strip-debug"];
    let (image, output) = t.link(&flags);
    assert_verdict(&output, "full");
    assert_eq!(run(&image).status.code(), Some(0));
    // Change executable bytes without changing the file's size or mtime.
    // A missing content digest must never bless this as an unchanged input.
    let mut bytes = std::fs::read(&object).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
    let text = (0..view.section_count())
        .find_map(|i| {
            let section = view.section(i)?;
            (view.section_name(section) == Some(b".text")).then_some(section)
        })
        .unwrap();
    let immediate = text.file_range(bytes.len()).unwrap().start + 1;
    let mtime = std::fs::metadata(&object).unwrap().modified().unwrap();
    for exit in [7u8, 0, 9] {
        bytes[immediate] = exit;
        std::fs::write(&object, &bytes).unwrap();
        std::fs::File::open(&object)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let (image, output) = t.link(&flags);
        assert_verdict(&output, "full");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("candidate bytes exceeds"), "{stderr}");
        assert_eq!(run(&image).status.code(), Some(exit as i32));
        assert_eq!(
            std::fs::read(&image).unwrap(),
            link_image(&t, "scratch", &flags, UNCACHED)
        );
    }
    // A settled full read restores stamp-based null linking as before.
    std::thread::sleep(std::time::Duration::from_millis(60));
    agrees_with_scratch(&t, &flags, Some(9));
}
