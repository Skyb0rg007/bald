//! Incremental metadata must agree with a scratch link after an input edit.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, readelf_ok, x86_64_host};

const FLAGS: &[&str] = &["--no-fork", "--stats", "--incremental"];
const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

#[test]
fn big_endian_pc_transplants_use_the_outputs_byte_order() {
    use bald_test_support_base::elf_core::output_ok;
    use std::process::Command;
    let triple = "aarch64_be-linux-gnu";
    let flags = [FLAGS, &["-z", "max-page-size=4096"]].concat();
    for kind in ["R_AARCH64_PREL16", "R_AARCH64_PREL32", "R_AARCH64_PREL64"] {
        let mut t = TestDir::new();
        t.objects.push(t.path("input.o"));
        for (step, offset) in [32, 40, 32, 40].into_iter().enumerate() {
            std::fs::write(
                t.path("input.s"),
                format!(
                    ".text\n.globl _start\n_start: .word {step}\n\
                 .space 32-(.-_start)\n.quad 0,0,0\n\
                 .reloc _start+{offset},{kind},value\n\
                 .data\n.globl value\nvalue: .quad 7\n"
                ),
            )
            .unwrap();
            output_ok(
                Command::new("clang")
                    .args(["-target", triple, "-c"])
                    .arg(t.path("input.s"))
                    .arg("-o")
                    .arg(&t.objects[0]),
                "assemble big-endian input",
            );
            let (image, output) = t.link(&flags);
            assert!(output.status.success(), "{:?}", output);
            if step > 0 {
                assert_verdict(&output, "patch");
            }
            assert!(
                std::fs::read(image).unwrap() == link_image(&t, "fresh", &flags, UNCACHED),
                "{triple} {kind}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn moved_absolute_fields_keep_loader_relocation_sites_current() {
    if !x86_64_host() {
        return;
    }
    for (pack, writable) in [
        ("none", false),
        ("relr", false),
        ("none", true),
        ("relr", true),
    ] {
        let mut t = TestDir::new();
        let attributes = if writable { "awx" } else { "ax" };
        let packing = format!("--pack-dyn-relocs={pack}");
        let flags = [FLAGS, &["-pie", "-z", "notext", &packing]].concat();
        for (step, offset) in [32, 32, 40, 40, 32].into_iter().enumerate() {
            t.objects.clear();
            t.compile(
                "pointer.s",
                &format!(
                    ".section .text.pointer,\"{attributes}\",@progbits\n.globl _start\n_start: mov ${step},%eax; ret\n\
                 .space 24-(.-_start)\n.quad 0,0,0,0\n\
                 .reloc _start+24,R_X86_64_64,value\n\
                 .reloc _start+{offset},R_X86_64_64,value\n\
                 .data\n.globl value\n.hidden value\nvalue: .quad 7\n"
                ),
                &[],
            );
            let (image, output) = t.link(&flags);
            assert!(output.status.success(), "{:?}", output);
            if matches!(step, 1 | 3) {
                assert_verdict(&output, "patch");
            }
            assert!(
                std::fs::read(image).unwrap() == link_image(&t, "fresh", &flags, UNCACHED),
                "stale {pack} loader relocation after edit {step}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let (_, output) = t.link(&flags);
            assert_verdict(&output, "null");
        }
    }
}

#[test]
fn fde_search_table_dependencies_survive_body_patches() {
    if !x86_64_host() {
        return;
    }
    for unrelocated_pc in [false, true] {
        let mut t = TestDir::new();
        let object = t.compile("frame.s", ".text\n.globl _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\nmov $60,%eax; xor %edi,%edi; syscall\n", &[]);
        let mut bytes = std::fs::read(&object).unwrap();
        let view = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
        let eh = (0..view.section_count())
            .filter_map(|i| view.section(i))
            .find(|&s| view.section_name(s) == Some(b".eh_frame"))
            .unwrap()
            .file_range(bytes.len())
            .unwrap()
            .start;
        let cie_len = u32::from_le_bytes(bytes[eh..eh + 4].try_into().unwrap()) as usize + 4;
        let fde = eh + cie_len;
        if unrelocated_pc {
            // Leave a valid, constant PC-relative initial location instead of
            // the usual relocation. Its bytes now feed the search table.
            let relocation = (0..view.section_count())
                .filter_map(|i| view.section(i))
                .find(|&s| view.section_name(s) == Some(b".rela.eh_frame"))
                .unwrap()
                .file_range(bytes.len())
                .unwrap()
                .start;
            bytes[relocation + 8..relocation + 12].fill(0); // R_X86_64_NONE
        }
        let flags = [FLAGS, &["--eh-frame-hdr"]].concat();
        for value in [1u32, 0, 1, 2] {
            let field = fde + if unrelocated_pc { 8 } else { 12 };
            bytes[field..field + 4].copy_from_slice(&value.to_le_bytes());
            std::fs::write(&object, &bytes).unwrap();
            let (image, output) = t.link(&flags);
            assert!(output.status.success(), "{:?}", output);
            // After a re-placing patch only re-placing patches apply.
            let replaced = String::from_utf8_lossy(&output.stderr).contains("replace-link");
            if !unrelocated_pc && value == 2 && !replaced {
                assert_verdict(&output, "patch");
            }
            let fresh = link_image(&t, "fresh", &flags, UNCACHED);
            if replaced {
                // A re-placed image matches a fresh one in behaviour: it runs,
                // and its live FDE covers the edited range.
                assert_eq!(run(&image).status.code(), Some(0));
                let covers = |dump: String| {
                    dump.lines().any(|line| {
                        line.contains(" FDE ")
                            && line.split("pc=").nth(1).and_then(|range| {
                                // `a..b` (GNU) or `a...b` (LLVM).
                                let (from, to) =
                                    range.split_whitespace().next()?.split_once("..")?;
                                let to = to.trim_start_matches('.');
                                let at = |hex: &str| u64::from_str_radix(hex, 16).ok();
                                Some(at(to)? - at(from)? == u64::from(value))
                            }) == Some(true)
                    })
                };
                let dump = readelf_ok(&["--debug-dump=frames"], &image);
                assert!(covers(dump.clone()), "{value}: {dump}");
                continue;
            }
            assert!(
                std::fs::read(image).unwrap() == fresh,
                "stale FDE search table: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

#[test]
fn symbol_size_relocations_follow_resized_definitions() {
    if !x86_64_host() {
        return;
    }
    for (kind, instruction) in [
        ("SIZE32", "mov $foo@SIZE, %edi"),
        ("SIZE64", "movabs $foo@SIZE, %rdi"),
    ] {
        for placement in ["same object", "separate object", "archive"] {
            let mut t = TestDir::new();
            let caller =
                format!(".text\n.globl _start\n_start: {instruction}; mov $60,%eax; syscall\n");
            let definition = ".section .text.foo,\"ax\",@progbits\n.globl foo\n.type foo,@function\nfoo: mov $1,%eax; ret\n.size foo,.-foo\n";
            let body = if placement != "same object" {
                t.compile("start.s", &caller, &[]);
                definition.to_string()
            } else {
                format!("{caller}{definition}")
            };
            let object = t.compile("foo.s", &body, &[]);
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_verdict(&output, "full");
            assert_eq!(run(&exe).status.code(), Some(6));
            // An immediate edit keeps sizes fixed and should still patch.
            t.objects.pop();
            let edited = body.replace("foo: mov $1", "foo: mov $2");
            t.compile("foo.s", &edited, &[]);
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_verdict(&output, "patch");
            assert_eq!(run(&exe).status.code(), Some(6));
            // Keep addresses stable while growing the function within its slot.
            t.objects.pop();
            assert_eq!(
                t.compile("foo.s", &edited.replace("; ret", "; nop; ret"), &[]),
                object
            );
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_eq!(
                run(&exe).status.code(),
                Some(7),
                "{kind}, placement={placement}"
            );
            assert!(
                std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
                "cached image differs from a scratch link"
            );
            assert_verdict(&output, "full");
            let (_, output) = t.link(FLAGS);
            assert_verdict(&output, "null");
        }
    }
}

#[test]
fn changed_fde_cie_associations_require_a_full_link() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let source = r#"
.text
.globl _start
_start: mov $60,%eax; xor %edi,%edi; syscall
.section .text.foo,"ax",@progbits
.globl foo
.type foo,@function
foo: ret
.size foo,.-foo
.section .eh_frame,"a",@progbits
.p2align 3
.Lcie1:
.long .Lcie1_end - .Lcie1 - 4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 16
.uleb128 1
.byte 0x1b
.byte 0x0c,7,8
.p2align 3
.Lcie1_end:
.Lcie2:
.long .Lcie2_end - .Lcie2 - 4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -4
.byte 16
.uleb128 1
.byte 0x1b
.byte 0x0c,7,8
.p2align 3
.Lcie2_end:
.Lfde:
.long .Lfde_end - .Lfde - 4
.long . - .Lcie1
.long foo - .
.long 1
.uleb128 0
.byte 0x90,1
.p2align 3
.Lfde_end:
"#;
    t.compile("unwind.s", source, &[]);
    let (exe, output) = t.link(FLAGS);
    assert_verdict(&output, "full");
    let before = readelf_ok(&["-wf"], &exe);
    t.objects.pop();
    t.compile(
        "unwind.s",
        &source.replace(".long . - .Lcie1", ".long . - .Lcie2"),
        &[],
    );
    let (exe, output) = t.link(FLAGS);
    assert_ne!(readelf_ok(&["-wf"], &exe), before);
    assert!(
        std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
        "cached image differs from a scratch link"
    );
    assert_verdict(&output, "full");
}

#[test]
fn large_symbol_sizes_are_not_lost_to_cache_saturation() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let source = ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n.globl foo\n.type foo,@function\nfoo: ret\n.size foo,0x100000001\n";
    t.compile("large.s", source, &[]);
    let (_, output) = t.link(FLAGS);
    assert_verdict(&output, "full");
    t.objects.pop();
    t.compile(
        "large.s",
        &source.replace("0x100000001", "0x100000002"),
        &[],
    );
    let (exe, output) = t.link(FLAGS);
    assert!(
        std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
        "cached image differs from a scratch link"
    );
    assert_verdict(&output, "full");
}
