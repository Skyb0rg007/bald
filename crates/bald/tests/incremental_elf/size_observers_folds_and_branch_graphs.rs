#![cfg(not(windows))]
//! Warm incremental links that must equal fresh ones and then null-link:
//! `@SIZE` observers behind thin archives, oversized and ELF32 REL inputs;
//! identical code folding with compressed debug and merged strings; and
//! branch-to-branch graphs across archive members.

use bald_test_support_elf::elf_harness::x86_64_host;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_incremental::{checked, compile_asm, fixture, fresh_equal, link};
use std::path::Path;
use std::process::Command;

/// Link `inputs` warm into `out` and fresh into `scratch/out`, requiring
/// the same bytes, `exit` when given, and then a null link; an oversized
/// input may instead decline the null link for the inspection budget.
fn warm(dir: &Path, inputs: &[&str], flags: &[&str], exit: Option<i32>, budget_decline: bool) -> Image {
    let args = [&["--no-fork", "--stats", "--incremental", "--threads=1", "--build-id=sha1"], flags, inputs].concat();
    let log = link(dir, &args, false);
    fresh_equal(dir, &args);
    if let Some(exit) = exit {
        assert_eq!(Command::new(dir.join("out")).status().unwrap().code(), Some(exit), "{log}");
    }
    let null = link(dir, &args, false);
    if budget_decline && !null.contains("null-link:") {
        assert!(null.contains("performance policy: inspecting"), "{null}");
        assert!(null.contains("exceeds the 67108864-byte budget"), "{null}");
    } else {
        assert!(null.contains("null-link:"), "{null}");
    }
    assert!(std::fs::read(dir.join("out")).unwrap() == std::fs::read(dir.join("scratch/out")).unwrap(), "{null}");
    Image::read(&dir.join("out"))
}

/// `name.o` alone, `name.a` holding it, or a thin `name.a` naming it.
fn stored(dir: &Path, name: &str, members: &[&str], storage: &str) -> String {
    if storage == "direct" {
        return format!("{name}.o");
    }
    let archive = format!("{name}.a");
    std::fs::remove_file(dir.join(&archive)).ok();
    let flags = if storage == "thin" { "rcsT" } else { "rcs" };
    checked(Command::new("llvm-ar").current_dir(dir).args([flags, &archive]).args(members));
    archive
}

fn little(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte))
}

/// Direct and regular-archive inputs without the oversized padding are
/// `size_dependencies`' compressed cases.
#[test]
fn size_observers_in_thin_archives_and_oversized_inputs_follow_extent_edits() {
    if !x86_64_host() {
        return;
    }
    let temp = fixture();
    let dir = temp.path();
    for compression in ["zlib", "zstd"] {
        for storage in ["direct", "regular", "thin"] {
            for oversized in [false, true] {
                if storage != "thin" && !oversized {
                    continue;
                }
                compile_asm(
                    dir,
                    "x86_64-linux-gnu",
                    "ref",
                    ".data\n.globl reference\nreference:.long foo@SIZE+3\n.quad foo@SIZE-1\n\
                     .section .debug_info,\"\"\n.space 2048\n.quad foo\n",
                );
                checked(
                    Command::new("llvm-objcopy")
                        .current_dir(dir)
                        .args([&format!("--compress-debug-sections={compression}"), "ref.o"]),
                );
                if oversized {
                    let file = std::fs::OpenOptions::new().append(true).open(dir.join("ref.o")).unwrap();
                    file.set_len(file.metadata().unwrap().len() + (65 << 20)).unwrap();
                }
                let reference = stored(dir, "ref", &["ref.o"], storage);
                for size in [32, 48, 16, 40, 32] {
                    compile_asm(
                        dir,
                        "x86_64-linux-gnu",
                        "entry",
                        &format!(
                            ".text\n.globl _start,foo\n_start:mov $60,%eax;xor %edi,%edi;syscall\n\
                             .type foo,@function\nfoo:ret\n.space 95\n.size foo,{size}\n"
                        ),
                    );
                    let image = warm(dir, &["entry.o", &reference], &["-u", "reference"], Some(0), oversized);
                    let symbol = image.symbol("reference");
                    let why = format!("{compression} {storage} oversized {oversized} size {size}");
                    assert_eq!(little(image.bytes_at(symbol, 4)), size + 3, "{why}");
                    assert_eq!(little(image.bytes_at(symbol + 4, 8)), size - 1, "{why}");
                    assert_eq!(image.symbol_record("foo").size, size, "{why}");
                }
            }
        }
    }
}

/// LLVM cannot assemble `R_386_SIZE32`, so the test specializes a valid
/// `R_386_32` REL record, whose addend is implicit in the data.
#[test]
fn elf32_size_observers_with_implicit_addends_follow_extent_edits() {
    if !x86_64_host() {
        return;
    }
    let temp = fixture();
    let dir = temp.path();
    for storage in ["direct", "regular", "thin"] {
        compile_asm(dir, "i386-linux-gnu", "ref32", ".data\n.globl reference\nreference:.long foo+3\n");
        let relocations = Image::read(&dir.join("ref32.o")).expect(".rel.data").clone();
        assert_eq!(relocations.size, 8);
        let mut data = std::fs::read(dir.join("ref32.o")).unwrap();
        data[relocations.offset as usize + 4] = 38;
        std::fs::write(dir.join("ref32.o"), data).unwrap();
        let reference = stored(dir, "ref32", &["ref32.o"], storage);
        for size in [32, 0, 48, 16, 32] {
            compile_asm(
                dir,
                "i386-linux-gnu",
                "entry32",
                &format!(
                    ".text\n.globl _start,foo\n_start:mov $1,%eax;xor %ebx,%ebx;int $0x80\n\
                     .type foo,@function\nfoo:ret\n.space 95\n.size foo,{size}\n"
                ),
            );
            let image = warm(dir, &["entry32.o", &reference], &["-u", "reference"], None, false);
            assert_eq!(little(image.bytes_at(image.symbol("reference"), 4)), size + 3, "{storage} size {size}");
            assert_eq!(image.symbol_record("foo").size, size, "{storage} size {size}");
        }
    }
}

/// Full links recompute ICF candidates; `warm` still checks the complete
/// image, the null link and the runtime against a fresh link.
#[test]
fn folded_comdats_with_compressed_debug_and_merged_strings_follow_edits() {
    if !x86_64_host() {
        return;
    }
    let temp = fixture();
    let dir = temp.path();
    compile_asm(dir, "x86_64-linux-gnu", "stable", ".section .rodata.stable,\"a\"\n.space 32768,0x5a\n");
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl _start\n_start:call a;mov %eax,%ebx;call b;add %ebx,%eax;mov %eax,%edi;mov $60,%eax;syscall\n\
         .data\n.globl addresses\naddresses:.quad a,b\n",
    );
    let steps = [
        (21, 21, "suffix", 1024),
        (20, 21, "suffix", 1024),
        (20, 21, "suffix", 1030),
        (20, 21, "newest", 1030),
        (20, 22, "suffix", 1040),
        (21, 21, "suffix", 1024),
    ];
    for threads in ["--threads=1", "--threads=4"] {
        for archived in [false, true] {
            for (a, b, text, debug) in steps {
                for (name, value) in [("a", a), ("b", b)] {
                    compile_asm(
                        dir,
                        "x86_64-linux-gnu",
                        name,
                        &format!(
                            ".section .text.{name},\"axG\",@progbits,{name},comdat\n.globl {name}\n\
                             .type {name},@function\n{name}:mov ${value},%eax;ret\n.size {name},.-{name}\n\
                             .section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"prefix{text}\"\n.asciz \"{text}\"\n\
                             .section .debug_info,\"\"\n.space {debug}\n.quad {name}\n"
                        ),
                    );
                    checked(
                        Command::new("llvm-objcopy")
                            .current_dir(dir)
                            .args(["--compress-debug-sections=zlib", &format!("{name}.o")]),
                    );
                }
                let inputs: &[&str] = if archived {
                    checked(Command::new("llvm-ar").current_dir(dir).args(["rcs", "code.a", "a.o", "b.o"]));
                    &["entry.o", "code.a", "stable.o"]
                } else {
                    &["entry.o", "a.o", "b.o", "stable.o"]
                };
                let flags = ["--icf=all", "--compress-debug-sections=zlib", threads];
                let image = warm(dir, inputs, &flags, Some(a + b), false);
                let pointers = image.bytes_at(image.symbol("addresses"), 16);
                let why = format!("{threads} archived {archived} {a} {b} {text} {debug}");
                assert_eq!(pointers[..8] == pointers[8..], a == b, "{why}");
                assert!(image.expect(".debug_info").flags & 0x800 != 0, "{why}");
            }
        }
    }
}

/// An uncalled cycle must terminate the analysis, and data that looks like
/// a jump is not an edge.
#[test]
fn branch_to_branch_graphs_across_members_follow_edits_cycles_and_data() {
    if !x86_64_host() {
        return;
    }
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl _start\n_start:call first;mov %eax,%edi;mov $60,%eax;syscall\n",
    );
    let flags = ["--branch-to-branch", "--no-relax"];
    let members = ["first.o", "bridge.o", "ends.o"];
    for storage in ["direct", "regular", "thin"] {
        let mut inputs = Vec::new();
        for (target, pad) in [("left", 0), ("right", 0), ("left", 40), ("right", 0)] {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "first",
                &format!(
                    ".section .text.first,\"ax\"\n.globl first\n.type first,@function\nfirst:jmp localnext\n\
                     .size first,.-first\n.section .text.next,\"ax\"\nlocalnext:jmp bridge\n.space {pad}\n"
                ),
            );
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "bridge",
                &format!(
                    ".text\n.globl bridge\n.type bridge,@function\nbridge:jmp {target}\n.space {pad}\n\
                     .size bridge,.-bridge\n.data\n.byte 0xe9\n.long left-.\n"
                ),
            );
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "ends",
                ".text\n.globl left,right\nleft:mov $31,%eax;ret\nright:mov $47,%eax;ret\n",
            );
            inputs = if storage == "direct" {
                ["entry.o"].into_iter().chain(members).map(str::to_owned).collect()
            } else {
                vec!["entry.o".to_owned(), stored(dir, "chain", &members, storage)]
            };
            let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            warm(dir, &inputs, &flags, Some(if target == "left" { 31 } else { 47 }), false);
        }
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "bridge",
            ".text\n.globl bridge\nbridge:mov $31,%eax;ret\n.globl cycle1,cycle2\ncycle1:jmp cycle2\ncycle2:jmp cycle1\n",
        );
        if storage != "direct" {
            let flags = if storage == "thin" { "rcsT" } else { "rcs" };
            checked(Command::new("llvm-ar").current_dir(dir).args([flags, "chain.a"]).args(members));
        }
        let inputs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        warm(dir, &inputs, &flags, Some(31), false);
    }
}
