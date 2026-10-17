//! Zero-filled sections have a memory size even though they have no file body.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};

fn check_resizes(tls: bool) {
    if !x86_64_host() {
        return;
    }
    for incremental in [false, true] {
        let flags = if incremental {
            &["--no-fork", "--stats", "--incremental"][..]
        } else {
            &["--no-fork", "--stats"][..]
        };
        let mut t = TestDir::new();
        let (measure, section) = if tls {
            (
                "mov $buffer@TPOFF,%rdi; neg %edi",
                ".section .tbss,\"awT\",@nobits\n.type buffer,@tls_object",
            )
        } else {
            (
                "lea _end(%rip),%rdi; lea buffer(%rip),%rax; sub %rax,%rdi",
                ".bss",
            )
        };
        let source = |size, marker| {
            // A label need not have st_size. Its section still determines
            // segment geometry, _end and every local-exec TLS offset.
            format!(
                ".text\n.globl _start\n_start: mov ${marker},%ecx; .fill 32,1,0x90; {measure}; mov $60,%eax; syscall\n\
                 {section}\n.globl buffer\nbuffer: .skip {size}\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            )
        };
        t.compile("zero.s", &source(16, 1), &[]);
        let (image, output) = t.link(flags);
        assert_verdict(&output, "full");
        assert_eq!(run(&image).status.code(), Some(16));
        // An ordinary code edit with unchanged zero-fill still patches.
        t.objects.pop();
        t.compile("zero.s", &source(16, 2), &[]);
        let (image, output) = t.link(flags);
        assert_verdict(&output, "patch");
        assert_eq!(run(&image).status.code(), Some(16));
        for size in [8193, 17] {
            t.objects.pop();
            t.compile("zero.s", &source(size, 2), &[]);
            let (image, output) = t.link(flags);
            assert_eq!(
                run(&image).status.code(),
                Some(size & 255),
                "TLS={tls}, incremental={incremental}, size={size}"
            );
            assert!(
                std::fs::read(&image).unwrap()
                    == link_image(&t, "fresh", flags, &[("BALD_CACHE", "0")]),
                "cached image differs from a scratch link"
            );
            assert_verdict(&output, "full");
            let (_, output) = t.link(flags);
            assert_verdict(&output, "null");
        }
    }
}

#[test]
fn bss_resizes_refresh_segments_and_end_symbols() {
    check_resizes(false);
}

#[test]
fn tbss_resizes_refresh_tls_offsets_and_segments() {
    check_resizes(true);
}

#[test]
fn nobits_sizes_above_four_gib_keep_all_bits() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = &["--no-fork", "--stats", "--incremental"];
    for size in [0x1_0000_0001u64, 0x2_0000_0001] {
        t.objects.clear();
        t.compile(
            "large.s",
            &format!(
                ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
                 .bss\n.skip {size}\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
            &[],
        );
        let (image, output) = t.link(flags);
        assert!(
            std::fs::read(image).unwrap() == link_image(&t, "fresh", flags, &[("BALD_CACHE", "0")]),
            "cached image differs from a scratch link after a 64-bit size change"
        );
        assert_verdict(&output, "full");
    }
}
