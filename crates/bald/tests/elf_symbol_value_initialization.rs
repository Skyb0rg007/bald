//! Every symbol-value slot is initialized, including locals omitted from .symtab.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use std::process::Command;

#[test]
fn zero_discarded_and_split_local_values_are_initialized() {
    let mut t = TestDir::new();
    let mut source = String::from(
        r#"
.section .text.start,"ax",@progbits
.globl _start
_start:
 cmpq $17,probes(%rip)
 jne .Lfail
 mov probes+8(%rip),%rax
 cmpl $32768,(%rax)
 jne .Lfail
 mov probes+16(%rip),%rax
 cmpl $65535,(%rax)
 jne .Lfail
 xor %edi,%edi
 jmp .Lexit
.Lfail: mov $1,%edi
.Lexit: mov $60,%eax
 syscall
.section .data.live,"aw",@progbits
.globl probes
probes: .quad 0,dense_32768,dense_65535
# A relocation against the undefined null local must use value zero.
.reloc probes,R_X86_64_64,17
"#,
    );
    // Cross the production 2 * SPLIT_LOCALS boundary, including a null local
    // and the section symbols; threads=1 and threads=4 exercise both loops.
    for i in 0..65_536 {
        source.push_str(&format!(
            ".local dense_{i}\n.type dense_{i},@object\ndense_{i}: .long {i}\n"
        ));
    }
    source.push_str(
        r#"
.section .data.dead,"aw",@progbits
dead_local: .quad 42
.section .debug_info,"",@progbits
.quad dead_local
.section .note.GNU-stack,"",@progbits
"#,
    );
    let object = t.obj("locals.s", &source, &[]);
    for threads in ["1", "4"] {
        for discard in [false, true] {
            let output = t.path(&format!("out-{threads}-{discard}"));
            let mut command = Command::new(bald_executable());
            command
                .args([
                    "--no-fork",
                    "--gc-sections",
                    "--build-id=none",
                    "-e",
                    "_start",
                ])
                .arg(format!("--threads={threads}"))
                .env("BALD_CACHE", "off")
                .arg(&object)
                .arg("-o")
                .arg(&output);
            if discard {
                command.arg("--discard-all");
            }
            output_ok(&mut command, "link initialized local values");
            assert_eq!(run(&output).status.code(), Some(0), "{threads}, {discard}");
            let bytes = std::fs::read(&output).unwrap();
            let view = Elf64View::parse(&bytes).unwrap();
            let debug = view
                .sections()
                .find(|&section| view.section_name(section) == Some(b".debug_info"))
                .unwrap();
            let range = debug.file_range(bytes.len()).unwrap();
            assert_eq!(&bytes[range], &[0; 8], "discarded local tombstone");
        }
    }
}
