// These fixtures execute Linux x86-64 syscalls.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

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
