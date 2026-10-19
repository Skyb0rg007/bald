// These fixtures execute Linux x86-64 syscalls.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn marker_queries_keep_distinct_lengths_siblings_and_missing_weak_bounds() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    let long = format!("identifier_{}", "x".repeat(70));
    let mut assembly = String::from(
        ".text\n.globl _start\n.weak __start_absent\n.weak __start_decoy\n\
         _start: xor %edi,%edi\n\
         lea __start_absent(%rip),%rax\n test %rax,%rax\n jne fail\n\
         lea __start_decoy(%rip),%rax\n test %rax,%rax\n jne fail\n",
    );
    for name in ["a", "b", &long] {
        assembly.push_str(&format!(
            "lea __start_{name}(%rip),%rcx\n add (%rcx),%edi\n\
             lea __stop_{name}(%rip),%rax\n sub %rcx,%rax\n\
             cmp $4,%rax\n jne fail\n"
        ));
    }
    assembly.push_str(
        "mov $60,%eax\n syscall\n\
         fail: mov $1,%edi\n mov $60,%eax\n syscall\n\
         .section a,\"aw\",@progbits\n.long 11\n\
         .section b,\"aw\",@progbits\n.long 31\n",
    );
    assembly.push_str(&format!(
        ".section {long},\"aw\",@progbits\n.long 0\n\
         .section decoy,\"\",@progbits\n.long 99\n\
         .section .note.GNU-stack,\"\",@progbits\n"
    ));
    t.compile("lengths.s", &assembly, &[]);
    for gc in [false, true] {
        for threads in ["--threads=1", "--threads=8"] {
            let output = t.path("lengths");
            let mut command = Command::new(bald_executable());
            command
                .env("BALD_CACHE", "off")
                .args(["--no-fork", threads, "-o"])
                .arg(&output)
                .args(&t.objects);
            if gc {
                command.args(["--gc-sections", "-z", "nostart-stop-gc"]);
            }
            output_ok(&mut command, "link mixed-length section bounds");
            assert_eq!(run(&output).status.code(), Some(42));
        }
    }
}

#[test]
fn renamed_markers_become_undefined_when_their_section_is_collected() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    for retained in [false, true] {
        let mut t = TestDir::new();
        let load = if retained { "anchor" } else { "__start_my_sec" };
        t.compile(
            "markers.s",
            &format!(
                ".text\n.globl _start\n\
                 _start: mov {load}(%rip),%edi\n\
                 lea __stop_my_sec(%rip),%rax\n lea __start_my_sec(%rip),%rcx\n\
                 sub %rcx,%rax\n add %eax,%edi\n mov $60,%eax\n syscall\n\
                 .section .my.sec,\"aw\",@progbits\n.globl anchor\nanchor: .long 33\n\
                 .section .unused,\"aw\",@progbits\n.long 99\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        for threads in ["--threads=1", "--threads=8"] {
            for mode in ["start-stop-gc", "nostart-stop-gc"] {
                let output = t.path("out");
                let mut command = Command::new(bald_executable());
                command
                    .env("BALD_CACHE", "off")
                    .args([
                        "--no-fork",
                        "--gc-sections",
                        "--start-stop",
                        "-z",
                        mode,
                        threads,
                    ])
                    .arg("-o")
                    .arg(&output)
                    .args(&t.objects);
                if retained {
                    output_ok(&mut command, "link retained renamed markers");
                    assert_eq!(run(&output).status.code(), Some(37));
                    let sections = readelf_stdout(&["-SW"], &output);
                    assert!(!sections.contains(" .unused "), "{sections}");
                } else {
                    let result = command.output().unwrap();
                    assert!(
                        !result.status.success(),
                        "collected marker silently bound to zero"
                    );
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    assert!(
                        (stderr.contains("undefined") || stderr.contains("isn't defined"))
                            && stderr.contains("__start_my_sec"),
                        "{stderr}"
                    );
                }
            }
        }
    }
}

#[test]
fn weak_renamed_markers_of_collected_sections_are_zero() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "weak.s",
        ".text\n.globl _start\n.weak __start_my_sec\n\
         _start: lea __start_my_sec(%rip),%rax\n xor %edi,%edi\n\
         test %rax,%rax\n sete %dil\n mov $60,%eax\n syscall\n\
         .section .my.sec,\"aw\",@progbits\n.long 37\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for threads in ["--threads=1", "--threads=8"] {
        let output = t.path("weak");
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "--gc-sections", "--start-stop", threads, "-o"])
                .arg(&output)
                .args(&t.objects),
            "link weak renamed marker",
        );
        assert_eq!(run(&output).status.code(), Some(1));
        assert!(!readelf_stdout(&["-SW"], &output).contains(" .my.sec "));
    }
}

#[test]
fn explicit_marker_roots_survive_start_stop_gc() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "root.s",
        ".text\n.globl _start\n\
         _start: lea __start_items(%rip),%rax\n call *(%rax)\n\
         mov %eax,%edi\n mov $60,%eax\n syscall\n\
         .section items,\"aw\",@progbits\n.quad callback\n\
         .section .text.callback,\"ax\",@progbits\ncallback: mov $37,%eax\n ret\n\
         .section unused,\"aw\",@progbits\n.long 99\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    for threads in ["--threads=1", "--threads=8"] {
        for root in ["-u", "--require-defined"] {
            for marker in ["__start_items", "__stop_items"] {
                let output = t.path("root");
                output_ok(
                    Command::new(bald_executable())
                        .env("BALD_CACHE", "off")
                        .args([
                            "--no-fork",
                            "--gc-sections",
                            "-z",
                            "start-stop-gc",
                            threads,
                            root,
                            marker,
                            "-o",
                        ])
                        .arg(&output)
                        .args(&t.objects),
                    "link explicit marker GC root",
                );
                assert_eq!(run(&output).status.code(), Some(37));
                let sections = readelf_stdout(&["-SW"], &output);
                assert!(sections.contains(" items "), "{sections}");
                assert!(!sections.contains(" unused "), "{sections}");
            }
        }
    }
}

#[test]
fn private_markers_need_live_references_in_shared_libraries() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF compiler required");
        return;
    }
    for visibility in ["hidden", "internal", "version-local"] {
        for retained in [false, true] {
            let mut t = TestDir::new();
            let directive = if visibility == "version-local" {
                String::new()
            } else {
                format!(".{visibility} __start_items\n")
            };
            let body = if retained {
                "lea __start_items(%rip),%rax\n mov (%rax),%eax"
            } else {
                "mov $7,%eax"
            };
            let payload = if retained {
                ".long 37"
            } else {
                ".quad missing_definition"
            };
            t.compile(
                "private.s",
                &format!(
                    ".text\n.globl get\n.type get,@function\nget: {body}\n ret\n\
                     .section .text.dead,\"ax\",@progbits\n.globl dead\n.hidden dead\n\
                     dead: lea __start_items(%rip),%rax\n ret\n{directive}\
                     .section items,\"aw\",@progbits\n{payload}\n\
                     .section .note.GNU-stack,\"\",@progbits\n"
                ),
                &[],
            );
            let script = t.path("local.map");
            std::fs::write(&script, "{ global: get; local: *; };\n").unwrap();
            for threads in ["--threads=1", "--threads=8"] {
                let library = t.path("private.so");
                let mut command = Command::new(bald_executable());
                command.env("BALD_CACHE", "off").args([
                    "--no-fork",
                    "-shared",
                    "--gc-sections",
                    "-z",
                    "defs",
                    threads,
                ]);
                if visibility == "version-local" {
                    command.arg(format!("--version-script={}", script.display()));
                }
                output_ok(
                    command.arg("-o").arg(&library).args(&t.objects),
                    "link private marker",
                );
                let sections = readelf_stdout(&["-SW"], &library);
                assert_eq!(
                    sections.contains(" items "),
                    retained,
                    "{visibility}: {sections}"
                );
                let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
                assert!(!dynsyms.contains("missing_definition"), "{dynsyms}");
            }
        }
    }
}
