#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn whole_section_aliases_respect_string_eligibility() {
    if !elf_x86_64_host() {
        return;
    }
    for terminated in [true, false] {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.s",
            ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n",
            &[],
        );
        let merge = t.obj(
            "merge.s",
            &format!(
                ".section .comment,\"MS\",@progbits,1\n.{} \"whole-merge-alias-payload\"\n",
                if terminated { "asciz" } else { "ascii" }
            ),
            &[],
        );
        let image = t.path("image");
        let mut link = Command::new(bald_executable());
        link.env("BALD_CACHE", "off")
            .args(["--no-fork", "--threads=4"])
            .arg(&main);
        for _ in 0..2_048 {
            link.arg(&merge);
        }
        let result = link.arg("-o").arg(&image).output().unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{error}");
        assert_eq!(run(&image).status.code(), Some(0));
        assert_eq!(
            readelf_stdout(&["-p", ".comment"], &image)
                .matches("whole-merge-alias-payload")
                .count(),
            if terminated { 1 } else { 2_048 }
        );
    }
}
