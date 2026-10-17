//! Incremental metadata must agree with a scratch link after an input edit.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, readelf_ok, x86_64_host};

const FLAGS: &[&str] = &["--no-fork", "--stats", "--incremental"];
const UNCACHED: &[(&str, &str)] = &[("BALD_CACHE", "0")];

#[test]
fn symbol_size_relocations_follow_resized_definitions() {
    if !x86_64_host() {
        return;
    }
    for (kind, instruction) in [
        ("SIZE32", "mov $foo@SIZE, %edi"),
        ("SIZE64", "movabs $foo@SIZE, %rdi"),
    ] {
        for placement in ["same object", "separate object", "archive"] {
            let mut t = TestDir::new();
            let caller =
                format!(".text\n.globl _start\n_start: {instruction}; mov $60,%eax; syscall\n");
            let definition = ".section .text.foo,\"ax\",@progbits\n.globl foo\n.type foo,@function\nfoo: mov $1,%eax; ret\n.size foo,.-foo\n";
            let body = if placement != "same object" {
                t.compile("start.s", &caller, &[]);
                definition.to_string()
            } else {
                format!("{caller}{definition}")
            };
            let object = t.compile("foo.s", &body, &[]);
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_verdict(&output, "full");
            assert_eq!(run(&exe).status.code(), Some(6));
            // An immediate edit keeps sizes fixed and should still patch.
            t.objects.pop();
            let edited = body.replace("foo: mov $1", "foo: mov $2");
            t.compile("foo.s", &edited, &[]);
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_verdict(&output, "patch");
            assert_eq!(run(&exe).status.code(), Some(6));
            // Keep addresses stable while growing the function within its slot.
            t.objects.pop();
            assert_eq!(
                t.compile("foo.s", &edited.replace("; ret", "; nop; ret"), &[]),
                object
            );
            if placement == "archive" {
                t.objects.pop();
                t.archive("libfoo.a", &[&object], "rcs");
            }
            let (exe, output) = t.link(FLAGS);
            assert_eq!(
                run(&exe).status.code(),
                Some(7),
                "{kind}, placement={placement}"
            );
            assert!(
                std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
                "cached image differs from a scratch link"
            );
            assert_verdict(&output, "full");
            let (_, output) = t.link(FLAGS);
            assert_verdict(&output, "null");
        }
    }
}

#[test]
fn changed_fde_cie_associations_require_a_full_link() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let source = r#"
.text
.globl _start
_start: mov $60,%eax; xor %edi,%edi; syscall
.section .text.foo,"ax",@progbits
.globl foo
.type foo,@function
foo: ret
.size foo,.-foo
.section .eh_frame,"a",@progbits
.p2align 3
.Lcie1:
.long .Lcie1_end - .Lcie1 - 4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 16
.uleb128 1
.byte 0x1b
.byte 0x0c,7,8
.p2align 3
.Lcie1_end:
.Lcie2:
.long .Lcie2_end - .Lcie2 - 4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -4
.byte 16
.uleb128 1
.byte 0x1b
.byte 0x0c,7,8
.p2align 3
.Lcie2_end:
.Lfde:
.long .Lfde_end - .Lfde - 4
.long . - .Lcie1
.long foo - .
.long 1
.uleb128 0
.byte 0x90,1
.p2align 3
.Lfde_end:
"#;
    t.compile("unwind.s", source, &[]);
    let (exe, output) = t.link(FLAGS);
    assert_verdict(&output, "full");
    let before = readelf_ok(&["-wf"], &exe);
    t.objects.pop();
    t.compile(
        "unwind.s",
        &source.replace(".long . - .Lcie1", ".long . - .Lcie2"),
        &[],
    );
    let (exe, output) = t.link(FLAGS);
    assert_ne!(readelf_ok(&["-wf"], &exe), before);
    assert!(
        std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
        "cached image differs from a scratch link"
    );
    assert_verdict(&output, "full");
}

#[test]
fn large_symbol_sizes_are_not_lost_to_cache_saturation() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let source = ".text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n.globl foo\n.type foo,@function\nfoo: ret\n.size foo,0x100000001\n";
    t.compile("large.s", source, &[]);
    let (_, output) = t.link(FLAGS);
    assert_verdict(&output, "full");
    t.objects.pop();
    t.compile(
        "large.s",
        &source.replace("0x100000001", "0x100000002"),
        &[],
    );
    let (exe, output) = t.link(FLAGS);
    assert!(
        std::fs::read(&exe).unwrap() == link_image(&t, "fresh", FLAGS, UNCACHED),
        "cached image differs from a scratch link"
    );
    assert_verdict(&output, "full");
}
