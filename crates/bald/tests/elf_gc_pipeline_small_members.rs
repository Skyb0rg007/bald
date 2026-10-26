//! Small selected members complete GC metadata after speculative parsing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_base::fs::make_file_link;
use std::process::Command;

#[test]
fn small_member_edges_keep_file_ids_across_pipeline_and_cache_paths() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("entry.s", ".text\n.globl _start\n_start: call member_0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let mut members = Vec::new();
    for i in 0..32 {
        // Unselected members interleave the selected chain: loaded indices
        // must remain distinct from compacted live-file positions.
        if i % 3 == 0 {
            members.push(t.obj(&format!("unused_{i}.s"), &format!(
                ".section .text.never_{i},\"ax\",@progbits\n.globl never_{i}\nnever_{i}: ret\n.section .note.GNU-stack,\"\",@progbits\n"
            ), &[]));
        }
        let body = if i == 31 {
            "mov $42,%eax".into()
        } else {
            format!("call member_{}", i + 1)
        };
        let source = format!(
            ".section .text.live_{i},\"ax\",@progbits\n.globl member_{i}\nmember_{i}: .cfi_startproc\n{body}\nret\n.cfi_endproc\n\
             .section .text.dead_{i},\"ax\",@progbits\n.globl dead_{i}\ndead_{i}: ret\n\
             .section .note.GNU-stack,\"\",@progbits\n"
        );
        let member = t.obj(&format!("member_{i}.s"), &source, &[]);
        assert!(std::fs::metadata(&member).unwrap().len() < 4096);
        members.push(member);
    }
    // Unselected bytes enable the large-archive pipeline without changing
    // the selected members' deliberately small parse work.
    members.push(t.obj("padding.s", ".section .padding,\"\",@progbits\n.zero 8388608\n.globl unused_padding\nunused_padding: .byte 0\n", &[]));
    let refs: Vec<_> = members.iter().map(|p| p.as_path()).collect();
    t.archive("members.a", &refs, "rcs");
    let lld = t.path("ld.lld");
    make_file_link(bald_executable(), &lld).unwrap();
    for (driver, linker) in [bald_executable(), lld].into_iter().enumerate() {
        for threads in ["--threads=1", "--threads=8"] {
            let cache_path = t.path(&format!("cache-{driver}-{threads}"));
            for cache in [std::path::Path::new("off"), &cache_path, &cache_path] {
                let image = t.path("image");
                output_ok(
                    Command::new(&linker)
                        .env("BALD_CACHE", cache)
                        .args(["--no-fork", "--gc-sections", threads, "--build-id=uuid"])
                        .args(&t.objects)
                        .arg("-o")
                        .arg(&image),
                    "link small-member GC pipeline",
                );
                assert_eq!(run(&image).status.code(), Some(42));
                let symbols = readelf_stdout(&["-sW"], &image);
                assert!(
                    symbols
                        .lines()
                        .any(|line| { line.split_whitespace().last() == Some("member_31") })
                );
                assert!(!symbols.lines().any(|line| {
                    line.split_whitespace()
                        .last()
                        .is_some_and(|name| name.starts_with("dead_") || name.starts_with("never_"))
                }));
            }
        }
    }
}
