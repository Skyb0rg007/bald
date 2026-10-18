//! Retaining archive selection must preserve the merge planner's scan regime.
#![cfg(not(windows))]
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};

#[test]
fn retained_archive_closure_preserves_merge_order_and_suffix_folding() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "entry.s",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    let mut source = String::from(
        ".text\n.globl foo\nfoo: mov $42,%eax; ret\n.section .rodata.str1.1,\"aMSR\",@progbits,1\n",
    );
    // Enough distinct shard destinations and suffixes to distinguish the
    // small and large merge scans even when all references remain correct.
    for i in 0..256 {
        source.push_str(&format!(
            ".asciz \"prefix-{i}-suffix\"\n.asciz \"{i}-suffix\"\n"
        ));
    }
    let member = t.obj("member.s", &source, &[]);
    // The parse pipeline is selected by lazy input bytes, including members
    // the closure leaves out; avoid a libc/toolchain-dependent large archive.
    let padding = t.obj(
        "padding.s",
        ".section .padding,\"\"\n.globl padding\npadding: .space 8388608\n",
        &[],
    );
    t.archive("lib.a", &[&member, &padding], "rcs");
    let flags = [
        "--no-fork",
        "--stats",
        "--threads=8",
        "--gc-sections",
        "--icf=all",
    ];
    let image = t.link_ok(&flags);
    assert_eq!(run(&image).status.code(), Some(42));
    for section in [".text.edit", ".text", ".text.edit"] {
        t.objects.remove(0);
        t.compile("entry.s", &format!(".section {section},\"ax\",@progbits\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n"), &[]);
        let entry = t.objects.pop().unwrap();
        t.objects.insert(0, entry);
        let (image, output) = t.link(&flags);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(log.contains("archive-closure: reused 1 groups"), "{log}");
        assert_eq!(run(&image).status.code(), Some(42));
        assert!(
            std::fs::read(image).unwrap()
                == link_image(&t, "scratch", &flags, &[("BALD_CACHE", "0")]),
            "{log}"
        );
        assert_verdict(&t.link(&flags).1, "null");
    }
}
