//! Transplanting a field requires an independent old value and stable routing.
#![cfg(not(windows))]

use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_elf::elf_cache::assert_verdict;
use bald_test_support_elf::elf_harness::{link_image, x86_64_host};

const FLAGS: &[&str] = &["--no-fork", "--stats", "--incremental"];

fn check(t: &TestDir, flags: &[&str], exit: i32) {
    let (image, output) = t.link(flags);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        run(&image).status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        std::fs::read(image).unwrap() == link_image(t, "scratch", flags, &[("BALD_CACHE", "0")]),
        "cached bytes differ from a fresh link: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (_, output) = t.link(flags);
    assert_verdict(&output, "null");
}

#[test]
fn overlapping_old_fields_cannot_be_transplanted_independently() {
    if !x86_64_host() {
        return;
    }
    for partial in [false, true] {
        let mut t = TestDir::new();
        for (step, second) in [32, 40, 32, 40].into_iter().enumerate() {
            t.objects.clear();
            // In the first generation the second relocation overwrites all or
            // part of the first. Separating them must recover foo's own value.
            let second = if partial && second == 32 { 36 } else { second };
            t.compile(
                "a.s",
                &format!(
                    ".text\n.globl _start\n_start: mov _start+32(%rip),%rdi; mov $60,%eax; syscall\n\
                 .space 32-(.-_start)\n.quad {step}\n.quad 0\n\
                 .reloc _start+32,R_X86_64_64,foo\n\
                 .reloc _start+{second},R_X86_64_64,bar\n\
                 .globl foo,bar\n.set foo,0x12345678\n.set bar,0x23456789\n"
                ),
                &[],
            );
            check(&t, FLAGS, if second == 32 { 0x89 } else { 0x78 });
        }
    }
}

#[test]
fn branch_chain_opcode_edits_refresh_unchanged_callers() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    t.compile("bar.s", ".text\n.globl bar\nbar: mov $42,%eax; ret\n", &[]);
    for mode in ["--branch-to-branch", "--no-branch-to-branch"] {
        let flags = [FLAGS, &[mode, "--no-relax"]].concat();
        for (step, op) in ["jmp", "call", "jmp", "call"].into_iter().enumerate() {
            if t.objects.len() == 3 {
                t.objects.pop();
            }
            t.compile(
                "foo.s",
                &format!(
                    ".section .text.foo,\"ax\",@progbits\n.globl foo,bar\n.hidden foo,bar\n\
                 foo: {op} bar; add $1,%eax; ret\n"
                ),
                &[],
            );
            let exit = if op == "jmp" { 42 } else { 43 };
            // With chaining disabled, these ordinary PC32 transplants stay fast.
            if mode == "--no-branch-to-branch" && step > 0 {
                let (_, output) = t.link(&flags);
                assert_verdict(&output, "patch");
            }
            check(&t, &flags, exit);
        }
    }
}

#[test]
fn unchanged_branch_chains_keep_ordinary_body_patches() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    t.compile(
        "foo.s",
        ".text\n.globl foo,bar\n.hidden foo,bar\nfoo: jmp bar\n",
        &[],
    );
    let flags = [FLAGS, &["--branch-to-branch", "--no-relax"]].concat();
    for (step, value) in [42, 43, 44].into_iter().enumerate() {
        if t.objects.len() == 3 {
            t.objects.pop();
        }
        t.compile(
            "bar.s",
            &format!(".text\n.globl bar\nbar: mov ${value},%eax; ret\n"),
            &[],
        );
        if step > 0 {
            let (_, output) = t.link(&flags);
            assert_verdict(&output, "patch");
        }
        check(&t, &flags, value);
    }
}

#[test]
fn moved_jump_edges_and_small_target_eligibility_refresh_callers() {
    if !x86_64_host() {
        return;
    }
    for resized_symbol in [false, true] {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
            &[],
        );
        t.compile("bar.s", ".text\n.globl bar\nbar: mov $42,%eax; ret\n", &[]);
        let flags = [FLAGS, &["--branch-to-branch", "--no-relax"]].concat();
        for step in 0..4 {
            if t.objects.len() == 3 {
                t.objects.pop();
            }
            let alternate = step % 2 != 0;
            let (before, after, size) = if resized_symbol {
                // The chain planner only inspects entries <= 8 bytes. Changing
                // this heuristic's eligibility can enable routing in other files.
                (
                    "",
                    if alternate { ".byte 1" } else { ".byte 0" },
                    if alternate { 8 } else { 9 },
                )
            } else {
                (
                    if alternate { "nop" } else { "" },
                    if alternate { "" } else { "nop" },
                    0,
                )
            };
            t.compile("foo.s", &format!(
                ".section .text.foo,\"ax\",@progbits\n.globl foo,bar\n.hidden foo,bar\n\
                 .type foo,@function\nfoo: {before}\njmp bar\n{after}\n.space 16-(.-foo)\n.size foo,{size}\n"), &[]);
            check(&t, &flags, 42);
        }
    }
}

#[test]
fn archive_branch_changes_are_combined_across_members() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
        &[],
    );
    let flags = [FLAGS, &["--branch-to-branch", "--no-relax"]].concat();
    for op in ["jmp", "call", "jmp"] {
        let foo = t.obj(
            "foo.s",
            &format!(".text\n.globl foo,bar\n.hidden foo,bar\nfoo: {op} bar; add $1,%eax; ret\n"),
            &[],
        );
        let bar = t.obj("bar.s", ".text\n.globl bar\nbar: mov $42,%eax; ret\n", &[]);
        if t.objects.len() == 2 {
            t.objects.pop();
        }
        // The changed edge is in the first member; the last one is unchanged.
        t.archive("libfuncs.a", &[&foo, &bar], "rcs");
        check(&t, &flags, if op == "jmp" { 42 } else { 43 });
    }
}

#[test]
fn unrelocated_jump_edits_recheck_the_branch_planners_fast_gate() {
    if !x86_64_host() {
        return;
    }
    for incremental in [false, true] {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            ".text\n.globl _start\n_start: call foo; mov %eax,%edi; mov $60,%eax; syscall\n",
            &[],
        );
        t.compile("foo.s", ".section .text.foo,\"ax\",@progbits\n.globl foo,bar\n.hidden foo,bar\n.type foo,@function\nfoo: jmp bar; add $1,%eax; ret\n.size foo,.-foo\n", &[]);
        t.compile("bar.s", ".text\n.globl bar\nbar: mov $42,%eax; ret\n", &[]);
        let base = if incremental { FLAGS } else { &FLAGS[..2] };
        let flags = [base, &["--branch-to-branch", "--no-relax"]].concat();
        for opcode in [0x90, 0xe9, 0x90, 0xe9] {
            if t.objects.len() == 4 {
                t.objects.pop();
            }
            // Its bytes alone control whether the planner searches for edges
            // anywhere in the link, even though this helper has no relocations.
            t.compile("helper.s", &format!(".section .text.helper,\"ax\",@progbits\n.globl helper\nhelper: .byte {opcode},0,0,0,0\n"), &[]);
            check(&t, &flags, 42);
        }
    }
}

#[test]
fn branch_cycles_and_code_data_reclassification_match_fresh_graphs() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("start.s", ".text\n.globl _start\n_start: mov $42,%edi; mov $60,%eax; syscall\n.data\n.quad foo,bridge\n", &[]);
    let flags = [FLAGS, &["--branch-to-branch", "--no-relax"]].concat();
    for (attributes, target) in [
        ("ax", "bridge"),
        ("ax", "foo"),
        ("aw", "foo"),
        ("ax", "bridge"),
        ("ax", "foo"),
    ] {
        t.objects.truncate(1);
        t.compile("graph.s", &format!(".section .graph,\"{attributes}\",@progbits\n.globl foo,bridge\n.hidden foo,bridge\n.type foo,@function\n.type bridge,@function\nfoo: jmp {target}\n.size foo,.-foo\nbridge: jmp foo\n.size bridge,.-bridge\n"), &[]);
        // The graph itself is cyclic. A separate entry executes, while linking
        // must terminate and both retained pointers keep their identities.
        check(&t, &flags, 42);
    }
}
