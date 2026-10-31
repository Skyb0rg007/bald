//! SHF_MERGE is only a request: ICF must follow the layout's actual eligibility.
#![cfg(not(windows))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{read_at_va, sym_addr};
use bald_test_support_elf::elf_harness::x86_64_host;
use std::process::Command;

fn check(sections: &str, body: &str, start: &str, distinct: bool) {
    if !x86_64_host() {
        return;
    }
    for globals in [false, true] {
        check_binding(sections, body, start, distinct, globals);
    }
}

fn check_binding(sections: &str, body: &str, start: &str, distinct: bool, globals: bool) {
    let mut t = TestDir::new();
    let mut source =
        format!(".text\n.globl _start\n_start:\n{start}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    for (function, target) in [("f", "a"), ("g", "b"), ("h", "a")] {
        source += &format!(
            ".section .text.{function},\"ax\",@progbits\n.globl {function}\n\
             {function}:\n{}\nret\n",
            body.replace("TARGET", target)
        );
    }
    source += sections;
    if globals {
        source += ".globl a,b\n";
    }
    source += ".data\n.globl probes\nprobes: .quad f,g,h\n";
    for revision in [1, 2] {
        t.objects.clear();
        // The second revision grows the data, so its relink is a full one.
        let data = ".quad 1\n".repeat(revision);
        let object = t.compile("merge.s", &format!("{source}{data}"), &[]);
        for (mode, cache) in [("--icf=none", false), ("--icf=all", true)] {
            let image = t.path(if cache { "cached" } else { "plain" });
            if cache && revision == 2 && !globals {
                std::fs::remove_file(&image).unwrap();
            }
            let out = output_ok(
                Command::new(bald_executable())
                    .args(["--no-fork", "--threads=2", "--stats", "--incremental", mode])
                    .arg(&object)
                    .arg("-o")
                    .arg(&image)
                    .env(
                        "BALD_CACHE",
                        if cache { t.path("cache") } else { "0".into() },
                    ),
                "link merge eligibility regression",
            );
            assert_eq!(
                run(&image).status.code(),
                Some(i32::from(distinct)),
                "{mode}/{revision}"
            );
            let pointers = read_at_va(&image, sym_addr(&image, "probes"), 24);
            let pointers: Vec<_> = pointers
                .as_chunks::<8>()
                .0
                .iter()
                .map(|bytes| u64::from_le_bytes(*bytes))
                .collect();
            assert_eq!(
                pointers[0] != pointers[1],
                distinct || !cache,
                "target folding {mode}/{revision}, globals={globals}"
            );
            assert_eq!(pointers[0] == pointers[2], cache, "clone folding");
            // Local bindings force analysis reuse; global bindings also exercise
            // the faster whole-image patch route with the same folding checks.
            if cache && revision == 2 {
                let stats = String::from_utf8_lossy(&out.stderr);
                assert!(
                    stats.lines().any(|line| line
                        .strip_prefix("bald: incremental icf-candidates: reused ")
                        .and_then(|text| text.split_whitespace().next())
                        .and_then(|count| count.parse::<usize>().ok())
                        .is_some_and(|count| count >= 3))
                        || globals
                            && stats
                                .lines()
                                .any(|line| line.starts_with("bald: patch-link:")),
                    "candidate analysis was not reused: {stats}"
                );
            }
        }
    }
}

#[test]
fn wide_strings_compare_beyond_the_first_character() {
    check(
        ".section .rodata.wide,\"aMS\",@progbits,4\na: .long 65,1,0\nb: .long 65,2,0\n",
        "mov $TARGET,%ecx\nmov 4(%rcx),%eax",
        "call f\nmov %eax,%ebx\ncall g\nsub %ebx,%eax",
        true,
    );
}

#[test]
fn relocated_constant_pools_compare_their_targets() {
    check(
        ".section .rodata.pointers,\"aM\",@progbits,8\na: .quad x\nb: .quad y\n\
         .section .rodata.values,\"a\",@progbits\nx: .long 1\ny: .long 2\n",
        "mov $TARGET,%ecx\nmov (%rcx),%rcx\nmov (%rcx),%eax",
        "call f\nmov %eax,%ebx\ncall g\nsub %ebx,%eax",
        true,
    );
}

#[test]
fn writable_merge_sections_keep_independent_storage() {
    check(
        ".section .data.merge,\"awM\",@progbits,4\na: .long 0\nb: .long 0\n",
        "mov $TARGET,%ecx\nmov (%rcx),%eax",
        "movl $1,a\ncall g\nmov %eax,%ebx\ncall f\nsub %ebx,%eax",
        true,
    );
}

#[test]
fn genuinely_merged_strings_still_allow_function_folding() {
    check(
        ".section .rodata.str.a,\"aMS\",@progbits,1\na: .asciz \"same\"\n\
         .section .rodata.str.b,\"aMS\",@progbits,1\nb: .asciz \"same\"\n",
        "mov $TARGET,%ecx\nmovzbl (%rcx),%eax",
        "call f\nmov %eax,%ebx\ncall g\nsub %ebx,%eax",
        false,
    );
}

#[test]
fn equal_strings_in_distinct_output_sections_keep_their_addresses() {
    check(
        ".section .custom.a,\"aMS\",@progbits,1\na: .asciz \"same\"\n\
         .section .custom.b,\"aMS\",@progbits,1\nb: .asciz \"same\"\n",
        "mov $TARGET,%eax",
        "call f\nmov %eax,%ebx\ncall g\ncmp %ebx,%eax\nsetne %al\nmovzbl %al,%eax",
        true,
    );
}

#[test]
fn identical_strings_with_incompatible_placements_keep_their_addresses() {
    // prefix2 shares a content shard with "same". The first copy is at
    // offset 8; the second needs alignment 16 and cannot reuse that offset.
    check(
        ".section .rodata.str.low,\"aMS\",@progbits,1\n\
         .asciz \"prefix2\"\na: .asciz \"same\"\n\
         .section .rodata.str.high,\"aMS\",@progbits,1\n\
         .p2align 4\nb: .asciz \"same\"\n",
        "mov $TARGET,%eax",
        "call f\nmov %eax,%ebx\ncall g\ncmp %ebx,%eax\nsetne %al\nmovzbl %al,%eax",
        true,
    );
}

#[test]
fn nonallocated_merge_targets_keep_anchor_and_addend_separate() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "nonalloc.s",
        r#"
.text
.globl _start
_start:
 call f
 mov %eax,%ebx
 call g
 cmp %ebx,%eax
 setne %dil
 movzbl %dil,%edi
 mov $60,%eax
 syscall
.section .text.f,"ax",@progbits
f: mov $a+8,%eax
 ret
.section .text.g,"ax",@progbits
g: mov $b,%eax
 ret
.section .comment,"MS",@progbits,1
a: .asciz "prefix1"
b: .asciz "same"
.section .note.GNU-stack,"",@progbits
"#,
        &[],
    );
    for mode in ["--icf=none", "--icf=all"] {
        let image = t.link_ok(&["--no-fork", mode]);
        assert_eq!(run(&image).status.code(), Some(1), "{mode}");
    }
}

#[test]
fn comdat_and_plain_code_fold() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile("groups.s", ".text\n.globl _start\n_start: ret\n.section .text.a,\"axG\",@progbits,a,comdat\n.globl a\na: mov $42,%eax; ret\n.section .text.b,\"ax\",@progbits\n.globl b\nb: mov $42,%eax; ret\n.data\n.globl probes\nprobes: .quad a,b\n", &[]);
    {
        let mode = "--icf=all";
        let image = t.path("groups");
        output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", mode])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "link group ICF",
        );
        let pointers = read_at_va(&image, sym_addr(&image, "probes"), 16);
        assert_eq!(&pointers[..8], &pointers[8..]);
    }
}
