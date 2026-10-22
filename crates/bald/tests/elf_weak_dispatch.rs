#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::Command;

/// PLT32 is also legal in dispatch literals. Its addend need not include
/// the -4 instruction bias assumed when following a branch chain.
#[test]
fn branch_threading_preserves_dispatch_literals_and_their_retained_relocations() {
    use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for section in [".rodata,\"a\"", ".data,\"aw\"", ".text.table,\"ax\""] {
        let object = t.obj(
            "chain-table.s",
            &format!(
                ".text\n.globl _start,call_site\n_start:\ncall_site: call chain\n\
                 cmp $99,%eax\n jne fail\n\
                 lea slot(%rip),%rax\n movslq (%rax),%rcx\n add %rcx,%rax\n call *%rax\n\
                 cmp $42,%eax\n jne fail\n\
                 lea slot+8(%rip),%rax\n movslq -4(%rax),%rcx\n add %rcx,%rax\n call *%rax\n\
                 cmp $99,%eax\n jne fail\n\
                 xor %edi,%edi\n jmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
                 .globl first,chain\n.type first,@function\nfirst: push $42\n pop %rax\n ret\n\
                 .type chain,@function\nchain: jmp answer\n\
                 .section .text.answer,\"ax\",@progbits\n.globl answer\n\
                 .type answer,@function\nanswer: mov $99,%eax\n ret\n\
                 .section {section},@progbits\n.byte 0x90\n.globl slot\nslot: .long 0,0\n\
                 .reloc slot,R_X86_64_PLT32,first\n\
                 .reloc slot+4,R_X86_64_PLT32,chain-4\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
            for threads in ["--threads=1", "--threads=4"] {
                for optimized in [false, true] {
                    let image = t.path("chain-table");
                    let mut command = Command::new(&linker);
                    command.env("BALD_CACHE", "off").arg("--emit-relocs");
                    if linker == bald_executable() {
                        command.args([
                            "--no-fork",
                            threads,
                            // GNU-mode -O2 leaves branches alone (as ld does);
                            // ask for threading explicitly.
                            if optimized {
                                "--branch-to-branch"
                            } else {
                                "--no-branch-to-branch"
                            },
                        ]);
                    }
                    output_ok(
                        command.arg(&object).arg("-o").arg(&image),
                        "link chain table",
                    );
                    let output = Command::new(&image).output().unwrap();
                    assert_eq!(
                        output.status.code(),
                        Some(0),
                        "{linker:?}/{section}/{threads}/{optimized}: {output:?}"
                    );
                    let slot = sym_addr(&image, "slot");
                    let first = sym_addr(&image, "first");
                    let chain = sym_addr(&image, "chain");
                    assert_eq!(chain, first + 4, "fixture needs the adjacent branch");
                    let entries = read_at_va(&image, slot, 8);
                    for (index, target, bias) in [(0, first, 0), (1, chain, 4)] {
                        let entry = i32::from_le_bytes(
                            entries[index * 4..index * 4 + 4].try_into().unwrap(),
                        );
                        assert_eq!(
                            (slot + index as u64 * 4 + bias).wrapping_add_signed(i64::from(entry)),
                            target
                        );
                    }
                    let records = readelf_stdout(&["-rW"], &image);
                    for (offset, name) in [(slot, "first + 0"), (slot + 4, "chain - 4")] {
                        let record = records
                            .lines()
                            .find(|line| {
                                line.split_whitespace()
                                    .next()
                                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                                    == Some(offset)
                            })
                            .unwrap();
                        assert!(record.contains(name), "{record}");
                    }
                    let site = sym_addr(&image, "call_site");
                    let call = read_at_va(&image, site, 5);
                    assert_eq!(call[0], 0xe8);
                    let delta = i32::from_le_bytes(call[1..].try_into().unwrap());
                    let expected = if optimized && linker == bald_executable() {
                        sym_addr(&image, "answer")
                    } else {
                        chain
                    };
                    assert_eq!((site + 5).wrapping_add_signed(i64::from(delta)), expected);
                }
            }
        }
    }
}

/// PLT32 denotes L+A-P even outside code. Weak imports deliberately keep
/// S=0: taking S here instead of L turns a dispatch-table call into a crash.
#[test]
fn weak_plt_relative_dispatch_tables_reach_the_loader_bound_function() {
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
    for section in [".rodata,\"a\"", ".data,\"aw\"", ".text.table,\"ax\""] {
        let object = t.obj(
            "dispatch.s",
            &format!(
                ".text\n.globl _start\n_start:\n\
                 lea slot(%rip),%rax\n movslq (%rax),%rcx\n add %rcx,%rax\n call *%rax\n\
                 cmp $42,%eax\n jne fail\n\
                 lea slot+8(%rip),%rax\n movslq -4(%rax),%rcx\n add %rcx,%rax\n call *%rax\n\
                 cmp $42,%eax\n jne fail\n\
                 mov hook@GOTPCREL(%rip),%rax\n test %rax,%rax\n je fail\n\
                 cmp pointer(%rip),%rax\n jne fail\n\
                 xor %edi,%edi\n jmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
                 .weak hook\n.type hook,@function\n\
                 .section {section},@progbits\nslot: .long 0,0\n\
                 .reloc slot,R_X86_64_PLT32,hook\n\
                 .reloc slot+4,R_X86_64_PLT32,hook-4\n\
                 .data\npointer: .quad hook\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        for linked in [true, false] {
            for pie in ["-pie", "-no-pie"] {
                // GNU's unprovided weak non-PIE has no dynamic scope.
                if !linked && pie == "-no-pie" {
                    continue;
                }
                for threads in ["--threads=1", "--threads=4"] {
                    for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
                        let image = t.path("dispatch");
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
                        if linked {
                            command.arg(&library);
                        }
                        output_ok(command.arg("-o").arg(&image), "link weak dispatch table");
                        let output = Command::new(&image)
                            .env("LD_PRELOAD", &library)
                            .output()
                            .unwrap();
                        assert_eq!(
                            output.status.code(),
                            Some(0),
                            "{linker:?}/{section}/{linked}/{pie}/{threads}: {output:?}"
                        );
                        // Neither a dispatch-table entry nor an ordinary call
                        // grants the weak symbol a canonical nonzero address.
                        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                        let symbol = symbols
                            .lines()
                            .find(|line| line.ends_with(" hook"))
                            .unwrap();
                        assert!(
                            symbol.contains("0000000000000000") && symbol.contains(" UND "),
                            "{symbol}"
                        );
                    }
                }
            }
        }
    }
}

/// ELF32 uses in-place REL addends. Check both start-relative and
/// end-relative table entries without requiring an installed 32-bit loader.
#[test]
fn i386_weak_dispatch_table_entries_name_the_plt_and_keep_rel_addends() {
    use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
    if !elf_x86_64_host() {
        eprintln!("skipping: x86 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "provider32.s",
        ".text\n.globl hook\n.type hook,@function\nhook: ret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &["-m32"],
    );
    let library = t.path("provider32.so");
    output_ok(
        Command::new("ld")
            .args(["-m", "elf_i386", "-shared"])
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link i386 provider",
    );
    for section in [".rodata,\"a\"", ".data,\"aw\"", ".text.table,\"ax\""] {
        let object = t.obj(
            "dispatch32.s",
            &format!(
                ".text\n.globl _start\n_start: mov $1,%eax\n xor %ebx,%ebx\n int $0x80\n\
                 .weak hook\n.type hook,@function\n\
                 .section {section},@progbits\n.globl slot\nslot: .long 0,-4\n\
                 .reloc slot,R_386_PLT32,hook\n.reloc slot+4,R_386_PLT32,hook\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &["-m32"],
        );
        for pie in ["-pie", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                for linker in [Path::new("ld").to_path_buf(), bald_executable()] {
                    let image = t.path("dispatch32");
                    let mut command = Command::new(&linker);
                    command
                        .env("BALD_CACHE", "off")
                        .args(["-m", "elf_i386", pie]);
                    if linker == bald_executable() {
                        command.args(["--no-fork", threads]);
                    }
                    output_ok(
                        command.arg(&object).arg(&library).arg("-o").arg(&image),
                        "link i386 dispatch table",
                    );
                    let sections = readelf_stdout(&["-SW"], &image);
                    let plt = sections
                        .lines()
                        .find_map(|line| {
                            let fields: Vec<_> = line.split_whitespace().collect();
                            let name = fields.iter().position(|&field| field == ".plt")?;
                            u32::from_str_radix(fields[name + 2], 16).ok()
                        })
                        .unwrap()
                        + 16;
                    let slot = sym_addr(&image, "slot");
                    let bytes = read_at_va(&image, slot, 8);
                    for (index, bias) in [(0, 0), (1, 4)] {
                        let entry =
                            u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
                        assert_eq!(
                            (slot as u32 + index as u32 * 4 + bias).wrapping_add(entry),
                            plt,
                            "{linker:?}/{section}/{pie}/{threads}/{index}"
                        );
                    }
                }
            }
        }
    }
}
