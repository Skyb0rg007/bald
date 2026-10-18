#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{
    available, clang_object, read_at_va, readelf_stdout, sym_addr,
};
use bald_test_support_elf::elf_debug::relr_places;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

#[test]
fn weak_large_model_calls_use_the_plt_without_acquiring_a_canonical_address() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "provider.s",
        ".text\n.globl hook\n.type hook,@function\nhook: mov $42,%eax\n ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let library = t.path("provider.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link provider",
    );
    for literal in [false, true] {
        let call = if literal {
            "mov offset(%rip),%rax"
        } else {
            "movabs $hook@PLTOFF,%rax"
        };
        let object = t.obj(
            "consumer.s",
            &format!(
                ".text\n.globl _start\n_start:\n\
                 lea _GLOBAL_OFFSET_TABLE_(%rip),%rbx\n {call}\n add %rbx,%rax\n call *%rax\n\
                 cmp $42,%eax\n jne fail\n\
                 mov hook@GOTPCREL(%rip),%rcx\n test %rcx,%rcx\n je fail\n\
                 xor %edi,%edi\n jmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
                 .weak hook\n.type hook,@function\n\
                 .section .rodata,\"a\",@progbits\noffset: .quad hook@PLTOFF\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        for linked_provider in [false, true] {
            for pie in ["-no-pie", "-pie"] {
                if !linked_provider && pie == "-no-pie" {
                    continue;
                }
                for threads in ["--threads=1", "--threads=4"] {
                    for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
                        // GNU's unprovided weak PLTOFF is a fixed zero;
                        // Bald supports loader-bound weak calls, as for PLT32.
                        if !linked_provider && linker != bald_executable() {
                            continue;
                        }
                        let image = t.path("consumer");
                        let mut command = Command::new(&linker);
                        command.env("BALD_CACHE", "off").args([
                            pie,
                            "--dynamic-linker",
                            "/lib64/ld-linux-x86-64.so.2",
                        ]);
                        if linker == bald_executable() {
                            command.args(["--no-fork", threads]);
                        }
                        command.arg(&object);
                        if linked_provider {
                            command.arg(&library);
                        }
                        output_ok(command.arg("-o").arg(&image), "link weak PLTOFF call");
                        let output = Command::new(&image)
                            .env("LD_PRELOAD", &library)
                            .output()
                            .unwrap();
                        assert_eq!(
                            output.status.code(),
                            Some(0),
                            "{linker:?}/{literal}/{linked_provider}/{pie}/{threads}"
                        );
                        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                        let hook = symbols
                            .lines()
                            .find(|line| line.split_whitespace().last() == Some("hook"))
                            .unwrap();
                        assert_eq!(
                            hook.split_whitespace().nth(1),
                            Some("0000000000000000"),
                            "{symbols}"
                        );
                    }
                }
            }
        }
    }
}

fn relative_records(image: &Path) -> Vec<(u64, u64)> {
    readelf_stdout(&["-rW"], image)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.get(2) == Some(&"R_RISCV_RELATIVE")).then(|| {
                (
                    u64::from_str_radix(fields[0], 16).unwrap(),
                    u64::from_str_radix(fields[3], 16).unwrap(),
                )
            })
        })
        .collect()
}

fn link_riscv(t: &TestDir, source: &str, check: impl Fn(&Path, bool, bool)) {
    if !available("clang") {
        eprintln!("skipping: clang RISC-V assembler required");
        return;
    }
    let object = clang_object(&t.path("input.s"), source, &["--target=riscv64-linux-gnu"]);
    // A shared object needs a dependency advertising glibc's RELR ABI.
    let provider = clang_object(
        &t.path("relr.s"),
        ".data\n.globl marker\nmarker: .quad 0\n",
        &["--target=riscv64-linux-gnu"],
    );
    let versions = t.path("relr.versions");
    std::fs::write(&versions, "GLIBC_ABI_DT_RELR { marker; };\n").unwrap();
    let library = t.path("relr.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld))
            .arg("-shared")
            .arg("--version-script")
            .arg(&versions)
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link RELR ABI provider",
    );
    // LLD also leaves these dynamic relocation coordinates unrelaxed.
    // The oracle is the final address of the pointer and its target.
    let linker = bald_executable();
    for mode in ["-pie", "-shared"] {
        for packed in [false, true] {
            for relaxed in [false, true] {
                for threads in ["--threads=1", "--threads=4"] {
                    let image = t.path("image");
                    let mut command = Command::new(&linker);
                    command
                        .env("BALD_CACHE", "off")
                        .args([mode, "-Bsymbolic", "-z", "notext"]);
                    if linker == bald_executable() {
                        command.args(["--no-fork", threads]);
                    }
                    if packed {
                        command.args(["-z", "pack-relative-relocs"]);
                        if mode == "-shared" {
                            command.arg(&library);
                        }
                    }
                    if !relaxed {
                        command.arg("--no-relax");
                    }
                    output_ok(
                        command.arg(&object).arg("-o").arg(&image),
                        "link relaxed dynamic relocations",
                    );
                    check(&image, packed, relaxed);
                }
            }
        }
    }
}

#[test]
fn symbolic_relocations_in_relaxed_code_follow_their_sites() {
    if !available("clang") {
        eprintln!("skipping: clang RISC-V assembler required");
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("input.s"),
        ".option norvc\n.section code,\"awx\",@progbits\n.balign 8\n\
         .globl _start\n_start: call callee\ncallee: ret\n\
         .globl pointer\npointer: .quad imported+7\n",
        &["--target=riscv64-linux-gnu"],
    );
    let provider = clang_object(
        &t.path("provider.s"),
        ".data\n.globl imported\n.type imported,@object\n.size imported,8\nimported: .quad 42\n",
        &["--target=riscv64-linux-gnu"],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let library = t.path("provider.so");
    output_ok(
        Command::new(&reference)
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link symbolic provider",
    );
    let linker = bald_executable();
    for mode in ["-no-pie", "-pie", "-shared"] {
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("consumer");
            let mut command = Command::new(&linker);
            command
                .env("BALD_CACHE", "off")
                .args([mode, "-z", "notext"]);
            if linker == bald_executable() {
                command.args(["--no-fork", threads]);
            }
            output_ok(
                command.arg(&object).arg(&library).arg("-o").arg(&image),
                "link relaxed symbolic site",
            );
            assert_eq!(sym_addr(&image, "pointer") - sym_addr(&image, "_start"), 8);
            let relocs = readelf_stdout(&["-rW"], &image);
            let record: Vec<_> = relocs
                .lines()
                .find(|line| line.contains("R_RISCV_64"))
                .unwrap()
                .split_whitespace()
                .collect();
            assert_eq!(
                u64::from_str_radix(record[0], 16).unwrap(),
                sym_addr(&image, "pointer"),
                "{relocs}"
            );
            assert_eq!(record.last(), Some(&"7"), "{relocs}");
        }
    }
}

#[test]
fn relative_addends_follow_targets_in_relaxed_sections() {
    let t = TestDir::new();
    link_riscv(
        &t,
        ".option norvc\n.text\n.globl _start\n_start: call callee\n\
         .globl target\ntarget: ret\ncallee: ret\n\
         .data\n.balign 8\n.globl pointer\npointer: .quad .text+8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        |image, packed, relaxed| {
            let pointer = sym_addr(image, "pointer");
            let target = sym_addr(image, "target");
            assert_eq!(
                target - sym_addr(image, "_start"),
                if relaxed { 4 } else { 8 }
            );
            if packed {
                assert_eq!(relr_places(image), [pointer]);
                assert_eq!(
                    u64::from_le_bytes(read_at_va(image, pointer, 8).try_into().unwrap()),
                    target
                );
            } else {
                assert_eq!(relative_records(image), [(pointer, target)]);
            }
        },
    );
}

#[test]
fn dynamic_relocation_sites_follow_deleted_instructions_and_recheck_relr_alignment() {
    let t = TestDir::new();
    for (calls, padding) in [(1, 0), (2, 0), (1, 4)] {
        for stable_target in ["target", "0"] {
            link_riscv(
                &t,
                &format!(
                    ".option norvc\n.section code,\"awx\",@progbits\n\
                 .option push\n.option norelax\n.balign 8\n.option pop\n\
                 .globl _start\n_start:\n{}\n\
                 .globl target\ntarget: ret\ncallee: ret\n\
                 .space {padding}\n.globl pointer\npointer: .quad target\n\
                 .data\n.balign 8\n.globl stable\nstable: .quad {stable_target}\n\
                 .section .note.GNU-stack,\"\",@progbits\n",
                    "call callee\n".repeat(calls),
                ),
                |image, packed, relaxed| {
                    // If the initial layout has no packable site, rebinning
                    // can retain its ordinary table even when a site aligns.
                    let packed = packed && (padding == 0 || stable_target == "target");
                    let pointer = sym_addr(image, "pointer");
                    let stable = sym_addr(image, "stable");
                    let target = sym_addr(image, "target");
                    assert_eq!(
                        target - sym_addr(image, "_start"),
                        (calls * if relaxed { 4 } else { 8 }) as u64
                    );
                    let mut records = relative_records(image);
                    records.sort_unstable();
                    if packed {
                        let mut expected = if stable_target == "target" {
                            vec![stable]
                        } else {
                            vec![]
                        };
                        if pointer.is_multiple_of(8) {
                            expected.push(pointer);
                        }
                        expected.sort_unstable();
                        let mut places = relr_places(image);
                        places.sort_unstable();
                        assert_eq!(places, expected);
                        assert_eq!(
                            records,
                            if pointer.is_multiple_of(8) {
                                vec![]
                            } else {
                                vec![(pointer, target)]
                            }
                        );
                        for place in places {
                            assert_eq!(
                                u64::from_le_bytes(read_at_va(image, place, 8).try_into().unwrap()),
                                target
                            );
                        }
                    } else {
                        let mut expected = vec![(pointer, target)];
                        if stable_target == "target" {
                            expected.push((stable, target));
                        }
                        expected.sort_unstable();
                        assert_eq!(records, expected);
                    }
                },
            );
        }
    }
}
