//! Folded COMDATs are transformation inputs even without a copy job.
use bald_test_support_incremental::{compile_asm, fixture, fresh_equal, link};

#[test]
fn editing_a_folded_comdat_rechecks_icf() {
    for (archive, compressed) in [(false, false), (true, false), (false, true), (true, true)] {
        let temp = fixture();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl _start\n_start: call first; call second; ret\n",
        );
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "first",
            ".section .text.first,\"axG\",@progbits,first,comdat\n.globl first\nfirst: mov $42,%eax; ret\n",
        );
        let mut args = vec![
            "--no-fork",
            "--threads=1",
            "--stats",
            "--icf=all",
            "--build-id=none",
            "entry.o",
            "first.o",
            if archive { "lib.a" } else { "second.o" },
        ];
        let debug = if compressed {
            args.push("--compress-debug-sections=zlib");
            "\n.section .debug_extra,\"\",@progbits\n.rept 512\n.asciz \"unchanged debug strings\"\n.endr\n"
        } else {
            ""
        };
        for value in [42, 43, 42, 44] {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "second",
                &format!(
                    ".section .text.second,\"axG\",@progbits,second,comdat\n.globl second\nsecond: mov ${value},%eax; ret\n{debug}"
                ),
            );
            if archive {
                bald_test_support_incremental::checked(
                    std::process::Command::new("llvm-ar")
                        .current_dir(dir)
                        .args(["rcs", "lib.a", "second.o"]),
                );
            }
            link(dir, &args, false);
            if compressed {
                let bytes = std::fs::read(dir.join("out")).unwrap();
                let elf = bald_elf64_view::Elf64View::parse(&bytes).unwrap();
                let debug = elf
                    .sections()
                    .find(|&s| elf.section_name(s) == Some(b".debug_extra".as_slice()))
                    .unwrap();
                assert_ne!(debug.flags() & bald_elf_types::SHF_COMPRESSED, 0);
            }
            fresh_equal(dir, &args);
            assert!(link(dir, &args, false).contains("null-link:"));
        }
    }
}
