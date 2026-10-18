#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout, sym_addr};
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};
use std::process::Command;

#[test]
fn defsym_size_relocations_use_the_alias_size_and_preserve_addends() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    for bits in [32, 64] {
        for binding in [".globl", ".weak"] {
            let mut t = TestDir::new();
            let (exit, flags) = if bits == 64 {
                ("mov %eax,%edi\n mov $60,%eax\n syscall", vec![])
            } else {
                ("mov %eax,%ebx\n mov $1,%eax\n int $0x80", vec!["-m32"])
            };
            let wide = if bits == 64 {
                "movabs $alias@SIZE+7,%rax\n cmp $7,%rax\n jne fail\n"
            } else {
                ""
            };
            let word = if bits == 64 { ".quad" } else { ".long" };
            t.compile(
                "sizes.s",
                &format!(
                    ".text\n.globl _start\n_start:\n{wide}\n\
                     call f\n cmp $7,%eax\n jne fail\n\
                     call g\n cmp $7,%eax\n jne fail\n\
                     call h\n cmp $20,%eax\n jne fail\n xor %eax,%eax\n jmp done\n\
                     fail: mov $1,%eax\ndone: {exit}\n\
                     .section .text.f,\"ax\",@progbits\n.globl f\nf: mov $alias@SIZE+7,%eax\n ret\n\
                     .section .text.g,\"ax\",@progbits\n.globl g\ng: mov $chain@SIZE+7,%eax\n ret\n\
                     .section .text.h,\"ax\",@progbits\n.globl h\nh: mov $target@SIZE+7,%eax\n ret\n\
                     .section .text.target,\"ax\",@progbits\n{binding} target\n\
                     .type target,@function\ntarget: ret\n.fill 12,1,0x90\n.size target,.-target\n\
                     .data\n.globl probes\nprobes: {word} f,g,h\n\
                     .section .note.GNU-stack,\"\",@progbits\n"
                ),
                &flags,
            );
            for icf in ["--icf=none", "--icf=all"] {
                for threads in ["--threads=1", "--threads=4"] {
                    let image = t.path("sizes");
                    output_ok(
                        Command::new(bald_executable())
                            .env("BALD_CACHE", "off")
                            .args([
                                "--no-fork",
                                icf,
                                threads,
                                "--defsym=alias=target",
                                "--defsym=chain=alias",
                            ])
                            .args(&t.objects)
                            .arg("-o")
                            .arg(&image),
                        "cold link alias sizes",
                    );
                    // Some x86-64 kernels lack IA32 execution support. Still
                    // check the linked SIZE32 fields and folding on those hosts.
                    match Command::new(&image).output() {
                        Err(error) if bits == 32 && error.raw_os_error() == Some(8) => {
                            eprintln!(
                                "skipping: native i386 execution unavailable; checking output fields"
                            );
                        }
                        result => assert_eq!(
                            result.unwrap().status.code(),
                            Some(0),
                            "{bits}/{binding}/{icf}/{threads}"
                        ),
                    }
                    let width = bits / 8;
                    let pointers = read_at_va(&image, sym_addr(&image, "probes"), width * 3);
                    let pointers: Vec<_> = pointers
                        .chunks_exact(width)
                        .map(|bytes| {
                            let mut word = [0; 8];
                            word[..width].copy_from_slice(bytes);
                            u64::from_le_bytes(word)
                        })
                        .collect();
                    for (address, expected) in pointers.iter().zip([7u32, 7, 20]) {
                        let code = read_at_va(&image, *address, 5);
                        assert_eq!(code[0], 0xb8);
                        assert_eq!(u32::from_le_bytes(code[1..].try_into().unwrap()), expected);
                    }
                    assert_ne!(pointers[0], pointers[2]);
                    assert_eq!(pointers[0] == pointers[1], icf == "--icf=all");
                }
            }
        }
    }
}

#[test]
fn gotoff_imports_get_copy_storage_and_canonical_function_addresses() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "provider.s",
        ".text\n.globl function\n.type function,@function\nfunction: mov $7,%eax\n ret\n\
         .data\n.globl data\n.type data,@object\n.size data,4\ndata: .long 11\n\
         .globl function_pointer\n.type function_pointer,@object\n.size function_pointer,8\n\
         function_pointer: .quad function\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let library = t.path("provider.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&library),
        "link reference provider",
    );
    t.compile(
        "consumer.s",
        ".text\n.globl _start\n_start:\n\
         lea _GLOBAL_OFFSET_TABLE_(%rip),%rbx\n\
         movabs $data@GOTOFF,%rax\n mov (%rbx,%rax),%ebp\n\
         movabs $function@GOTOFF,%rax\n add %rbx,%rax\n\
         mov function_pointer@GOTPCREL(%rip),%rcx\n cmp (%rcx),%rax\n jne fail\n\
         call *%rax\n add %ebp,%eax\n cmp $18,%eax\n jne fail\n\
         xor %edi,%edi\n jmp done\nfail: mov $1,%edi\ndone: mov $60,%eax\n syscall\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for pie in ["-no-pie", "-pie"] {
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("consumer");
            output_ok(
                Command::new(bald_executable())
                    .env("BALD_CACHE", "off")
                    .args(["--no-fork", pie, threads])
                    .args(&t.objects)
                    .arg(&library)
                    .arg("-o")
                    .arg(&image),
                "cold link GOT-relative imports",
            );
            assert_eq!(run(&image).status.code(), Some(0), "{pie}/{threads}");
            let relocations = readelf_stdout(&["-rW"], &image);
            assert!(relocations.contains("R_X86_64_COPY"), "{relocations}");
        }
    }
}

#[test]
fn shared_gotoff_references_require_local_binding() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    let t = TestDir::new();
    check_preemptible_references(
        t.dir.path(),
        &Target {
            header: "",
            ret: "ret",
            call: "call fn@PLT",
            assemble: &|source| {
                let object = source.with_extension("o");
                output_ok(
                    Command::new("cc")
                        .arg("-c")
                        .arg(source)
                        .arg("-o")
                        .arg(&object),
                    "assemble GOT-relative reference",
                );
                object
            },
        },
        &[Reference {
            name: "gotoff64",
            body: "lea _GLOBAL_OFFSET_TABLE_(%rip),%rax\n movabs $SYM@GOTOFF,%rdx\n add %rdx,%rax",
            rtype: "R_X86_64_GOTOFF64",
        }],
    );
}

#[test]
fn unrelated_absolute_symbols_do_not_allow_preemptible_pc_relative_references() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler required");
        return;
    }
    for (field, relocation) in [
        (".byte", "R_X86_64_PC8"),
        (".word", "R_X86_64_PC16"),
        (".long", "R_X86_64_PC32"),
        (".quad", "R_X86_64_PC64"),
    ] {
        for kind in ["@function", "@notype"] {
            for absolute in [
                "",
                ".globl unrelated\n.hidden unrelated\n.set unrelated,42\n",
            ] {
                let mut t = TestDir::new();
                t.compile(
                    "relative.s",
                    &format!(
                        ".text\n.globl get\nget: {field} target-.\n\
                     .section .text.target,\"ax\",@progbits\n\
                     .globl target\n.type target,{kind}\ntarget: ret\n{absolute}\n\
                     .section .note.GNU-stack,\"\",@progbits\n"
                    ),
                    &[],
                );
                for threads in ["--threads=1", "--threads=4"] {
                    let image = t.path("relative.so");
                    let link = |local| {
                        let mut command = Command::new(bald_executable());
                        command
                            .env("BALD_CACHE", "off")
                            .args(["--no-fork", "-shared", threads]);
                        if local {
                            command.arg("-Bsymbolic");
                        }
                        command
                            .args(&t.objects)
                            .arg("-o")
                            .arg(&image)
                            .output()
                            .unwrap()
                    };
                    let refused = link(false);
                    let diagnostic = String::from_utf8_lossy(&refused.stderr);
                    assert!(
                        !refused.status.success()
                            && diagnostic.contains(relocation)
                            && diagnostic.contains("preemptible symbol"),
                        "{kind}/{absolute:?}: {diagnostic}"
                    );
                    let accepted = link(true);
                    assert!(
                        accepted.status.success(),
                        "{}",
                        String::from_utf8_lossy(&accepted.stderr)
                    );
                }
            }
        }
    }
}
