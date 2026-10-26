//! Weak marker liveness must survive bounded-name and fallback queries.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn collected_and_retained_markers_cover_the_64_name_boundary() {
    if !elf_x86_64_host() {
        return;
    }
    for count in [1, 63, 64, 65] {
        let mut t = TestDir::new();
        let mut source = String::from(".text\n.globl _start\n_start:\n");
        for index in 0..count {
            let retained = count == 64 || (count != 1 && index % 3 == 0);
            if retained {
                source.push_str(&format!("mov value_{index}(%rip),%eax\n"));
            }
            source.push_str(&format!(
                ".weak __start_marker_{index}\nlea __start_marker_{index}(%rip),%rax\n\
                 test %rax,%rax\n{} fail\n",
                if retained { "jz" } else { "jnz" }
            ));
        }
        source.push_str(
            "mov $42,%edi\nmov $60,%eax\nsyscall\nfail:mov $1,%edi\nmov $60,%eax\nsyscall\n",
        );
        for index in 0..count {
            source.push_str(&format!(
                ".section marker_{index},\"aw\",@progbits\nvalue_{index}:.long 37\n"
            ));
        }
        source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        // Earlier matching sections are all dead. A later file's live match
        // must still define the marker, including when all 64 bits are set.
        let mut dead = String::new();
        for index in 0..count {
            dead.push_str(&format!(
                ".section marker_{index},\"aw\",@progbits\n.long 91\n"
            ));
        }
        dead.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        t.compile("dead.s", &dead, &[]);
        t.compile("markers.s", &source, &[]);
        let lld = t.path("ld.lld");
        make_file_link(bald_executable(), &lld).unwrap();
        for linker in [bald_executable(), lld, "ld".into()] {
            let image = t.path("image");
            let mut command = Command::new(&linker);
            command
                .env("BALD_CACHE", "off")
                .args(["--gc-sections", "-z", "start-stop-gc"])
                .args(&t.objects)
                .arg("-o")
                .arg(&image);
            output_ok(&mut command, "link marker liveness boundary");
            assert_eq!(
                run(&image).status.code(),
                Some(42),
                "count={count}, linker={linker:?}"
            );
        }
    }
}
