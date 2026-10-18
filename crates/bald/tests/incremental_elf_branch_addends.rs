//! Branch proofs must follow the complete destination, including the addend.
#![cfg(not(windows))]
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};

#[test]
fn named_branch_addends_follow_current_chain_destinations() {
    if !x86_64_host() {
        return;
    }
    for addend in [0, 5, -5] {
        let mut t = TestDir::new();
        // Some assemblers choose PC32 for `call foo+offset`. Request the
        // valid PLT32 form explicitly to exercise branch-chain routing.
        t.compile(
            "start.s",
            &format!(
                ".text\n.globl _start\n_start: .byte 0xe8\n.long 0\n\
             .reloc _start+1,R_X86_64_PLT32,foo{:+}\nmov %eax,%edi; mov $60,%eax; syscall\n",
                addend - 4
            ),
            &[],
        );
        t.compile(
            "ends.s",
            ".text\n.globl bar,baz\nbar: mov $42,%eax; ret\nbaz: mov $43,%eax; ret\n",
            &[],
        );
        let flags = [
            "--no-fork",
            "--stats",
            "--incremental",
            "--branch-to-branch",
            "--no-relax",
        ];
        for (step, target) in ["bar", "baz", "bar", "baz"].into_iter().enumerate() {
            if step > 0 {
                t.objects.pop();
            }
            let source = if addend >= 0 {
                format!("foo: .space {addend},0x90\nbridge: jmp {target}\n")
            } else {
                format!("bridge: jmp {target}\nfoo: ret\n")
            };
            t.compile("bridge.s", &format!(
                ".text\n.globl foo,bridge\n.type foo,@function\n.type bridge,@function\n{source}"
            ), &[]);
            let (image, output) = t.link(&flags);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                run(&image).status.code(),
                Some(if target == "bar" { 42 } else { 43 }),
                "addend={addend}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                std::fs::read(image).unwrap()
                    == link_image(&t, "scratch", &flags, &[("BALD_CACHE", "0")]),
                "reused branch differs from scratch: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let (_, output) = t.link(&flags);
            assert_verdict(&output, "null");
        }
    }
}
