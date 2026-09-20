#![cfg(not(windows))]

//! ELF end-to-end tests: fast relink.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_dynamic::elf_dynamic::*;
use bald_test_support_elf::elf_cache::*;
use std::process::Command;

#[test]
fn full_relink_overwrites_poisoned_tail_padding() {
    use std::os::unix::fs::MetadataExt as _;
    if !elf_x86_64_host() {
        return;
    }
    for padding in 1..=8 {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            &format!(
                ".global _start\n.text\n_start: mov $60,%eax; xor %edi,%edi; syscall\n\
                 .section .trailing,\"\",@progbits\n.fill {padding},1,42\n"
            ),
            &[],
        );
        let exe = t.path("out");
        let link = || {
            let result = Command::new(env!("CARGO_BIN_EXE_bald"))
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "--build-id=sha1", "-o"])
                .arg(&exe)
                .args(&t.objects)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        };
        link();
        let fresh = std::fs::read(&exe).unwrap();
        let inode = std::fs::metadata(&exe).unwrap().ino();
        std::fs::write(&exe, vec![0xa5; fresh.len()]).unwrap();
        link();
        assert_eq!(std::fs::metadata(&exe).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&exe).unwrap(), fresh, "padding {padding}");
        assert_eq!(run(&exe).status.code(), Some(0));
    }
}

#[test]
fn fast_relink_null_and_touch() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(relink_verdict(&out), "full");
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    let cache = t.path("out.bald-cache");
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        0,
        "full link armed hint"
    );

    // Unchanged relink: null.
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "null",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        1,
        "null link did not arm hint"
    );

    // Timestamp churn with identical bytes: still null (content-verified).
    let obj = t.path("a.o");
    let bytes = std::fs::read(&obj).unwrap();
    std::fs::write(&obj, &bytes).unwrap();
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "null",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // A subsequent full link clears the advisory hint even when the cache's
    // structural tables remain reusable and persist() only updates fields in
    // place. This is what keeps ordinary edit/full loops on their established
    // pool lifecycle.
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-o")
        .arg(&exe)
        .args(["--no-fork", "--stats", "--incremental"])
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(relink_verdict(&out), "full");
    assert_eq!(
        std::fs::read(&cache).unwrap()[102],
        0,
        "full link kept hint"
    );
}

#[test]
fn fast_relink_patch_matches_scratch_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // Same-size edit: the imm32 constant changes, shape does not.
    // (compile() pushes to the object list; pop the duplicate entry.)
    t.compile("a.s", &FAST_A_ASM.replace("$0x2a", "$0x3b"), &[]);
    t.objects.pop();
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x3b));

    // The invariant: the patched output is byte-identical to a from-scratch
    // full link of the same inputs.
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap(),
        "patched output differs from a scratch full link"
    );
}

#[test]
fn fast_relink_follows_positional_input_renames() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (_exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(relink_verdict(&out), "full");

    // Rust changes the hash in each codegen object's filename after an edit.
    // Preserve position and path length, move the exact same bytes, and prove
    // that the relaxed command identity still requires a content check.
    let renamed = t.path("b.o");
    std::fs::rename(&t.objects[0], &renamed).unwrap();
    t.objects[0] = renamed;
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "null",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // The cache paths and strict command hash were committed in place, so a
    // repeat invocation is an ordinary stat-only null link.
    let (_, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(relink_verdict(&out), "null");

    // A real shape-preserving edit at the renamed path still enters the
    // existing patch proof, and the result keeps its scratch-identity rule.
    t.compile("b.s", &FAST_A_ASM.replace("$0x2a", "$0x4d"), &[]);
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x4d));

    // And the two events may occur in one invocation, which is Cargo's real
    // shape: a fresh hashed name whose bytes also contain the source edit.
    t.compile("c.s", &FAST_A_ASM.replace("$0x2a", "$0x5e"), &[]);
    let combined = t.objects.pop().unwrap();
    std::fs::remove_file(&t.objects[0]).unwrap();
    t.objects[0] = combined;
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x5e));

    // Variable-length path rewrites would require moving cache fields; the
    // production fast path deliberately refuses them.
    let longer = t.path("longer-name.o");
    std::fs::rename(&t.objects[0], &longer).unwrap();
    t.objects[0] = longer;
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(relink_verdict(&out), "full");
    assert_eq!(run(&exe).status.code(), Some(0x5e));

    let scratch = t.path("rename-scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(std::fs::read(exe).unwrap(), std::fs::read(scratch).unwrap());
}

#[test]
fn fast_relink_patches_more_than_eight_files() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    const FILES: usize = 64;
    for i in 0..FILES {
        t.compile(
            &format!("f{i}.s"),
            &format!(".globl value{i}\nvalue{i}:\n    movl ${i}, %eax\n    ret\n"),
            &[],
        );
    }
    let mut start = String::from(".globl _start\n_start:\n    xorl %edi, %edi\n");
    for i in 0..FILES {
        start.push_str(&format!("    call value{i}\n    addl %eax, %edi\n"));
    }
    start.push_str("    movl $60, %eax\n    syscall\n");
    t.compile("start.s", &start, &[]);
    let args = ["--no-fork", "--stats"];
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(run(&exe).status.code(), Some(224));

    // The old eight-file limit forced this otherwise-valid batch through a
    // full link. Every edit preserves object and section shape.
    for i in 0..FILES {
        t.compile(
            &format!("f{i}.s"),
            &format!(
                ".globl value{i}\nvalue{i}:\n    movl ${}, %eax\n    ret\n",
                i + 1
            ),
            &[],
        );
        t.objects.pop();
    }
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(32));

    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap(),
        "multi-file patch differs from a scratch full link"
    );

    // The parallel collector must preserve both sides of a mixed verdict:
    // one real edit plus content-identical timestamp churn in every other
    // candidate. Repair records update the cache while the edit still forms
    // a patch, and the following invocation should therefore be a pure null.
    for i in 1..FILES {
        let object = t.path(&format!("f{i}.o"));
        let bytes = std::fs::read(&object).unwrap();
        std::fs::write(&object, bytes).unwrap();
    }
    t.compile(
        "f0.s",
        ".globl value0\nvalue0:\n    movl $2, %eax\n    ret\n",
        &[],
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(33));

    let scratch = t.path("scratch-mixed");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&scratch)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(scratch).unwrap()
    );

    let (_, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "null",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // One rejecting proof must cancel the parallel batch and take a correct
    // full link. Keep the other 63 files in the candidate set as identical
    // rewrites so this cannot accidentally exercise the serial small-batch
    // path.
    for i in 1..FILES {
        let object = t.path(&format!("f{i}.o"));
        let bytes = std::fs::read(&object).unwrap();
        std::fs::write(&object, bytes).unwrap();
    }
    t.compile(
        "f0.s",
        ".globl value0\nvalue0:\n    nop\n    movl $2, %eax\n    ret\n",
        &[],
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "full",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(33));

    let scratch = t.path("scratch-reject");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&scratch)
        .args(&t.objects)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(std::fs::read(exe).unwrap(), std::fs::read(scratch).unwrap());
}

#[test]
fn fast_relink_shape_drift_falls_back_to_full() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());

    // A size-changing edit (extra instruction) must be a full link.
    t.compile(
        "a.s",
        &FAST_A_ASM.replace("    ret", "    nop\n    ret"),
        &[],
    );
    t.objects.pop();
    let (exe, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "full",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // A relocation-window byte edit (different target symbol value via a
    // new data byte layout) — change what the lea points at by renaming
    // the data label's contents: keep it simple and edit the reloc's
    // ADDEND source line instead, which perturbs the rela section.
    t.compile(
        "a.s",
        &FAST_A_ASM.replace("lea msg(%rip)", "lea msg+1(%rip)"),
        &[],
    );
    t.objects.pop();
    let (_, out) = t.link(&["--no-fork", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "full",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn incremental_mode_layout_is_deterministic_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", FAST_A_ASM, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let exe = t.link_ok(&["--no-fork", "--incremental"]);
    assert_eq!(run(&exe).status.code(), Some(0x2a));
    let first = std::fs::read(&exe).unwrap();

    // Deterministic: a scratch incremental link reproduces the bytes.
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(first, std::fs::read(&scratch).unwrap());

    // Padded layout differs from the unpadded one (the slack is real)...
    let plain = t.path("plain");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-o"])
        .arg(&plain)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_ne!(first, std::fs::read(&plain).unwrap());

    // ...and the whole fast-relink ladder still composes with the mode:
    // an unchanged relink is null, a same-shape edit patches, and the
    // patch equals a scratch incremental link.
    let (_, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert!(out.status.success());
    let (_, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert_eq!(
        relink_verdict(&out),
        "null",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    t.compile("a.s", &FAST_A_ASM.replace("$0x2a", "$0x4d"), &[]);
    t.objects.pop();
    let (exe, out) = t.link(&["--no-fork", "--incremental", "--stats"]);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x4d));
}

#[test]
fn incremental_size_drift_patches_in_place() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Per-function sections, like -ffunction-sections: the edited function
    // owns its section, so its symbol (offset 0) never moves and the
    // drift stays local. helper2 in its own section gives the transplant
    // a real cross-section PLT32 to move.
    const DRIFT_A: &str = r#"
.section .text.value,"ax",@progbits
.globl value
value:
    lea msg(%rip), %rsi
    call helper2
    movl $0x2a, %eax
    ret
.section .text.helper2,"ax",@progbits
.globl helper2
helper2:
    ret
.data
msg: .byte 1
"#;
    let mut t = TestDir::new();
    t.compile("a.s", DRIFT_A, &[]);
    t.compile("start.s", FAST_START_ASM, &[]);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // Grow the function AND move its relocations (insert at the top):
    // still inside the ~18-byte section's quantized slot.
    t.compile(
        "a.s",
        &DRIFT_A.replace("value:\n", "value:\n    .fill 8, 1, 0x90\n"),
        &[],
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    // The invariant: identical to a from-scratch incremental link.
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );

    // Shrink back (also a drift patch), then overflow the slot (full link).
    t.compile("a.s", DRIFT_A, &[]);
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));

    t.compile(
        "a.s",
        &DRIFT_A.replace("value:\n", "value:\n    .fill 200, 1, 0x90\n"),
        &[],
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "full",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0x2a));
}

#[test]
fn incremental_c_function_edit_patches() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The dominant real-world edit: a compiled C function's body changes,
    // moving its size AND its st_size. -ffunction-sections isolates the
    // drift; -fno-asynchronous-unwind-tables removes eh_frame, covering
    // the no-unwind-tables path (the with-tables path is the next test).
    const FLAGS: &[&str] = &[
        "-O1",
        "-ffunction-sections",
        "-fno-asynchronous-unwind-tables",
        "-fno-pic",
    ];
    const MAIN: &str = r#"
int value(int x);
void _start(void) {
    int r = value(5);
    __asm__ volatile("mov $60, %%eax; mov %0, %%edi; syscall" :: "r"(r) : "eax", "edi");
}
"#;
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        "int value(int x) { int a = x + 7; return a * 3; }\n",
        FLAGS,
    );
    t.compile("main.c", MAIN, FLAGS);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(36));

    // Body edit: size and st_size both change.
    t.compile(
        "f.c",
        "int value(int x) { int a = x + 7; a *= 3; return a + 10; }\n",
        FLAGS,
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(46));

    // Identity vs scratch, including the repaired st_size in the symtab.
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );
}

#[test]
fn incremental_c_eh_frame_edit_patches() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Same body-edit scenario with unwind tables ON (the compiler default):
    // the input .eh_frame drifts — pc_range and the epilogue's
    // DW_CFA_advance_loc delta both move — and the patcher repairs the
    // output by copying the new FDE body over the recorded slot, restoring
    // the linker-written fields (CIE pointer, pc_begin). The extern call
    // makes value() a real frame (prologue/epilogue CFI rows), so the CFI
    // delta actually changes, not just pc_range.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fno-pic"];
    const MAIN: &str = r#"
int value(int x);
void _start(void) {
    int r = value(5);
    __asm__ volatile("mov $60, %%eax; mov %0, %%edi; syscall" :: "r"(r) : "eax", "edi");
}
"#;
    let mut t = TestDir::new();
    t.compile("h.c", "int helper(int x) { return x * 2; }\n", FLAGS);
    t.compile(
        "f.c",
        "int helper(int);\nint value(int x) { int a = helper(x) + 7; return a * 3; }\n",
        FLAGS,
    );
    t.compile("main.c", MAIN, FLAGS);
    let args = ["--no-fork", "--incremental", "--stats"];
    let (exe, out) = t.link(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(51));

    t.compile(
        "f.c",
        "int helper(int);\nint value(int x) { int a = helper(x) + 7; a *= 3; a ^= 12; return a + 10; }\n",
        FLAGS,
    );
    t.objects.pop();
    let (exe, out) = t.link(&args);
    assert!(out.status.success());
    assert_eq!(
        relink_verdict(&out),
        "patch",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(73));

    // Identity vs scratch: the repaired FDE (new pc_range, new CFI advance
    // delta) must match what a from-nothing incremental link produces.
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .args(&t.objects)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );
}

#[test]
fn incremental_shared_lib_exported_edit_patches() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An EXPORTED symbol's body edit in a shared library: st_size lives in
    // BOTH the static symtab and the dynsym, and the patcher repairs both
    // through the slots the writers record. Byte-identity vs a scratch
    // incremental link proves the dynsym entry (and the untouched hash
    // tables around it) came out exactly right.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fPIC"];
    for (strip, large) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut t = TestDir::new();
        if large {
            let mut source = String::from(".text\n.type many_base,@function\nmany_base: ret\n");
            for i in 0..131073 {
                source.push_str(&format!(
                    ".globl many_export_{i}\n.set many_export_{i},many_base\n"
                ));
            }
            source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
            t.compile("many.s", &source, &["-fPIC"]);
        }
        // Both bodies must land in the same quantized slot (96 covers sizes
        // 22..=32 at need = size*1.5+48); a bare leaf at -O1 is 9 bytes and
        // would cross a slot edge on any growth.
        t.compile(
            "lib.c",
            "int value(int x) { int a = x + 7; a *= 3; a ^= 12; return a + 10; }\n",
            FLAGS,
        );
        let mut args = vec!["--no-fork", "--incremental", "-shared", "--stats"];
        if strip {
            args.push("-s");
        }
        let (_so, out) = t.link(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        t.compile(
            "lib.c",
            "int value(int x) { int a = x + 7; a *= 3; a ^= 12; a += x; return a + 10; }\n",
            FLAGS,
        );
        t.objects.pop();
        let (so, out) = t.link(&args);
        assert!(out.status.success());
        assert_eq!(
            relink_verdict(&out),
            "patch",
            "strip={strip}: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let scratch = t.path("scratch.so");
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(&args)
            .arg("-o")
            .arg(&scratch)
            .args(&t.objects)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(
            std::fs::read(&so).unwrap(),
            std::fs::read(&scratch).unwrap(),
            "strip={strip}"
        );
    }
}

#[test]
fn output_identical_across_thread_counts() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The sharded design PROMISES bit-identical output regardless of worker
    // count — shard assignment, intern order, and every prefix sum are
    // functions of command-line order, never of scheduling. Nothing had
    // ever pinned that promise. Nontrivial inputs on purpose: cross-file
    // calls, mergeable strings shared across objects, per-function
    // sections.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections"];
    let mut t = TestDir::new();
    for i in 0..12 {
        t.compile(
            &format!("f{i}.c"),
            &format!(
                "int g{next}(int);\nconst char *s{i} = \"shared string {k}\";\n\
                 int g{i}(int x) {{ return g{next}(x) * 3 + {i}; }}\n",
                next = i + 1,
                k = i % 3
            ),
            FLAGS,
        );
    }
    t.compile(
        "f12.c",
        "const char *s12 = \"shared string 0\";\nint g12(int x) { return x + 1; }\n",
        FLAGS,
    );
    t.compile(
        "main.s",
        ".globl _start\n.text\n_start:\n mov $5, %edi\n call g0\n mov %eax, %edi\n mov $60, %rax\n syscall\n",
        &[],
    );
    let out_for = |threads: Option<&str>, name: &str| -> Vec<u8> {
        let exe = t.path(name);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.args(["--no-fork", "-o"]).arg(&exe).args(&t.objects);
        if let Some(n) = threads {
            cmd.env("RAYON_NUM_THREADS", n);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(&exe).unwrap()
    };
    let deflt = out_for(None, "out.def");
    let one = out_for(Some("1"), "out.1");
    let two = out_for(Some("2"), "out.2");
    let three = out_for(Some("3"), "out.3");
    assert_eq!(deflt, one, "default vs 1 thread");
    assert_eq!(deflt, two, "default vs 2 threads");
    assert_eq!(deflt, three, "default vs 3 threads");
}

#[test]
fn corrupted_cache_never_changes_output() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The warm-relink cache is an UNTRUSTED accelerator: any corruption —
    // truncation, bit flips anywhere, garbage magic — must at worst force
    // a full relink, and the output must stay byte-identical to the
    // pristine link. Exercised in both regimes: unchanged inputs (null
    // verdict territory) and a content-identical rewrite of one object
    // (mtime churn, so the verification paths actually read the blob).
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fno-pic"];
    let mut t = TestDir::new();
    t.compile(
        "f.c",
        "int value(int x) { int a = x + 7; a *= 3; return a + 10; }\n",
        FLAGS,
    );
    t.compile(
        "main.c",
        "int value(int x);\nvoid _start(void) {\n    int r = value(5);\n    __asm__ volatile(\"mov $60, %%eax; mov %0, %%edi; syscall\" :: \"r\"(r) : \"eax\", \"edi\");\n}\n",
        FLAGS,
    );
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();
    assert_eq!(run(&exe).status.code(), Some(46));
    let cache_path = std::path::PathBuf::from(format!("{}.bald-cache", exe.display()));
    // The cache is written by a detached teardown pass; force it into
    // existence by relinking until it appears (bounded).
    for _ in 0..50 {
        if cache_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        t.link_ok(&args);
    }
    let pristine = std::fs::read(&cache_path).expect("cache file never appeared");
    assert!(pristine.len() > 200, "cache suspiciously small");

    let f_obj = t.objects[0].clone();
    let f_bytes = std::fs::read(&f_obj).unwrap();
    let mut variants: Vec<Vec<u8>> = Vec::new();
    for cut in [0usize, 7, 63, pristine.len() / 3, pristine.len() - 1] {
        variants.push(pristine[..cut.min(pristine.len())].to_vec());
    }
    for &off in &[
        0usize,
        5,
        40,
        71,
        pristine.len() / 4,
        pristine.len() / 2,
        pristine.len() - 9,
    ] {
        let mut v = pristine.clone();
        let i = off.min(v.len() - 1);
        v[i] ^= 0x5a;
        variants.push(v);
    }
    let mut garbage = pristine;
    garbage[..8].copy_from_slice(b"NOTCACHE");
    variants.push(garbage);

    for (k, v) in variants.iter().enumerate() {
        for churn in [false, true] {
            std::fs::write(&cache_path, v).unwrap();
            if churn {
                // Content-identical rewrite: new mtime, same bytes.
                std::fs::write(&f_obj, &f_bytes).unwrap();
            }
            let (exe, out) = t.link(&args);
            assert!(
                out.status.success(),
                "variant {k} churn {churn} failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                std::fs::read(&exe).unwrap(),
                reference,
                "variant {k} churn {churn} changed the output"
            );
        }
    }
}

#[test]
fn more_than_64k_sections_links_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // 65280+ sections push the section count into section 0's sh_size and
    // symbols into SHT_SYMTAB_SHNDX (st_shndx = SHN_XINDEX, real index in
    // a parallel u32 table). The entry path calls a function defined in
    // one of the LAST sections, so its resolution must go through the
    // extended table — a linker that reads the raw 0xffff either errors
    // or binds the wrong section.
    let mut src = String::with_capacity(4 << 20);
    src.push_str(".globl _start\n.section .text.start,\"ax\"\n_start:\n call fend\n mov $60, %eax\n syscall\n");
    for i in 0..65400 {
        src.push_str(&format!(".section .t{i},\"ax\"\n.globl f{i}\nf{i}: ret\n"));
    }
    src.push_str(".section .text.zz,\"ax\"\n.globl fend\nfend:\n mov $7, %edi\n ret\n");
    let mut t = TestDir::new();
    t.compile("big.s", &src, &[]);
    let (exe, out) = t.link(&["--no-fork"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&exe).unwrap();
    let shoff = usize::try_from(u64::from_le_bytes(bytes[0x28..0x30].try_into().unwrap())).unwrap();
    assert_eq!(
        u16::from_le_bytes(bytes[0x3c..0x3e].try_into().unwrap()),
        0,
        "extended section count must be stored in section zero"
    );
    assert_eq!(
        u16::from_le_bytes(bytes[0x3e..0x40].try_into().unwrap()),
        0xffff,
        "extended section-name index must use SHN_XINDEX"
    );
    let section_count = u64::from_le_bytes(bytes[shoff + 32..shoff + 40].try_into().unwrap());
    let section_names = u32::from_le_bytes(bytes[shoff + 40..shoff + 44].try_into().unwrap());
    assert!(section_count >= 0xff00);
    assert_eq!(u64::from(section_names), section_count - 1);
    assert_eq!(run(&exe).status.code(), Some(7));
}

#[test]
fn executable_auto_exports_definitions_a_dso_touches() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A definition in the EXECUTABLE that a linked shared library
    // references (or also defines) must land in the executable's dynsym
    // WITHOUT --export-dynamic, or the runtime linker binds the library's
    // side to its own copy and the two halves of the program silently
    // disagree. Found by differential fuzzing (round 68): a common split
    // across the boundary read as zero on one side. Both shapes here: a
    // back-reference from the .so to an exe function AND to exe data,
    // with the .so built by bald too.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path().to_str().unwrap().to_string();

    let libsrc = t.path("impl.c");
    std::fs::write(
        &libsrc,
        "extern int exe_state;\nint exe_hook(int);\n\
         int lib_go(int x) { exe_state += 7; return exe_hook(x) + exe_state; }\n",
    )
    .unwrap();
    let so = t.path("libback.so");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "int exe_state = 3;\nint exe_hook(int x) { return x * 2; }\n\
         int lib_go(int);\nint main(void) { return lib_go(5); }\n",
    )
    .unwrap();
    let exe = t.path("main.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lback"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // lib_go: exe_state 3+7=10, exe_hook(5)=10, return 20. A miss on the
    // export gives a load-time unresolved error or a wrong sum.
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(20),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
}

#[test]
fn tampered_output_recovers_byte_identical() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The output file itself is part of the null-link proof (size, mtime,
    // inode). A crashed previous link, disk trouble, or a stray tool
    // touching the output must never let a later relink serve stale or
    // corrupt bytes: every tamper shape here has to end byte-identical to
    // the pristine link.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fno-pic"];
    let mut t = TestDir::new();
    t.compile("f.c", DRIFT_F_BASE, FLAGS);
    t.compile("main.c", DRIFT_MAIN, FLAGS);
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();

    // Truncation (partial write / crash).
    let half = reference.len() / 2;
    std::fs::write(&exe, &reference[..half]).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after truncation");

    // Same-length corruption (bytes flipped, size unchanged).
    let mut bad = reference.clone();
    bad[reference.len() / 3] ^= 0xff;
    std::fs::write(&exe, &bad).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after corruption");

    // Deletion.
    std::fs::remove_file(&exe).unwrap();
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "after deletion");
}

#[test]
fn concurrent_identical_links_stay_correct() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Buggy build systems race identical link commands on one output.
    // Identical inputs produce identical bytes, so any interleaving of the
    // racers' writes must still land the correct image — and the cache
    // (atomic tmp+rename) must not end torn: a follow-up relink stays
    // correct too.
    const FLAGS: &[&str] = &["-O1", "-ffunction-sections", "-fno-pic"];
    let mut t = TestDir::new();
    t.compile("f.c", DRIFT_F_BASE, FLAGS);
    t.compile("main.c", DRIFT_MAIN, FLAGS);
    let args = ["--no-fork", "--incremental"];
    let exe = t.link_ok(&args);
    let reference = std::fs::read(&exe).unwrap();

    for _round in 0..3 {
        let children: Vec<_> = (0..4)
            .map(|_| {
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .arg("-o")
                    .arg(&exe)
                    .args(args)
                    .args(&t.objects)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for mut c in children {
            assert!(c.wait().unwrap().success());
        }
        assert_eq!(
            std::fs::read(&exe).unwrap(),
            reference,
            "racers corrupted the output"
        );
    }
    let exe = t.link_ok(&args);
    assert_eq!(std::fs::read(&exe).unwrap(), reference, "post-race relink");
    assert_eq!(run(&exe).status.code(), Some(50));
}

#[test]
fn lto_relink_never_takes_the_null_path() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An LTO link's output depends on the plugin's compilation, which a
    // stat sweep cannot reproduce — the null path is vetoed. Pin it: the
    // second identical invocation must NOT null-link, and must still
    // produce a working executable.
    if !glibc_static_available() || !clang_llvmgold_available() {
        eprintln!("skipping: glibc static or LLVMgold not installed");
        return;
    }
    // The link below passes -fuse-ld=lld (inert: the -B directory wins, it
    // only stops clang probing). clang REJECTS the flag outright when lld is
    // not installed, which fails the test for an environmental reason that
    // has nothing to do with the linker under test.
    if Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("m.c");
    std::fs::write(
        &src,
        "static int inner(int x) { return x * 6; }\nint main(void) { return inner(7); }\n",
    )
    .unwrap();
    let obj = t.path("m.o");
    let out = Command::new("clang")
        .args(["-O2", "-flto", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bdir = bald_as_ld(&t);
    let exe = t.path("m.out");
    let link = || {
        Command::new("clang")
            .arg(format!("-B{}", bdir.display()))
            .args(["-fuse-ld=lld"]) // ignored: -B wins; keeps clang from probing
            .args(["-flto", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&obj)
            .arg("-Wl,--stats")
            .output()
            .unwrap()
    };
    let first = link();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(42));
    let second = link();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(!err.contains("null-link"), "LTO relink null-linked:\n{err}");
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn aarch64_incremental_drift_patches_and_matches_scratch() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A leaf-function size drift exercises the whole conservative AArch64
    // path: slot resize, symtab st_size repair, and default .eh_frame FDE
    // repair. The patch is useful only if it is byte-identical to a scratch
    // link, which remains the oracle on every architecture.
    // clang cross-targets without a cross-gcc install (same tooling as
    // tests/aarch64.rs, so this runs wherever those do).
    if Command::new("clang")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: clang not available");
        return;
    }
    let t = TestDir::new();
    let write_and_compile = |src: &str| {
        let s = t.path("f.c");
        std::fs::write(&s, src).unwrap();
        let out = Command::new("clang")
            .args([
                "-target",
                "aarch64-linux-gnu",
                "-O1",
                "-ffunction-sections",
                "-fno-pic",
                "-c",
            ])
            .arg(&s)
            .arg("-o")
            .arg(t.path("f.o"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    write_and_compile(DRIFT_F_BASE);
    let s = t.path("main.s");
    std::fs::write(
        &s,
        ".globl _start\n_start:\n bl value\n mov w8, #93\n svc #0\n",
    )
    .unwrap();
    let out = Command::new("clang")
        .args(["-target", "aarch64-linux-gnu", "-c"])
        .arg(&s)
        .arg("-o")
        .arg(t.path("main.o"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = t.path("out");
    let link = || {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&exe)
            .args(["--no-fork", "--incremental", "--stats"])
            .arg(t.path("f.o"))
            .arg(t.path("main.o"))
            .output()
            .unwrap()
    };
    let first = link();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    write_and_compile(DRIFT_F_EDIT);
    let second = link();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        relink_verdict(&second),
        "patch",
        "aarch64 leaf-function drift should patch:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .arg(t.path("f.o"))
        .arg(t.path("main.o"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );
}

#[test]
fn aarch64_incremental_same_size_relocation_window_patches() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if Command::new("clang")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: clang not available");
        return;
    }
    // The BL relocation is unchanged and its input window is untouched;
    // only a same-size immediate well beyond that window changes. Saving
    // and restoring the already-linked window is architecture-neutral.
    let t = TestDir::new();
    let compile = |name: &str, src: &str| {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let out = Command::new("clang")
            .args(["-target", "aarch64-linux-gnu", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(s.with_extension("o"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    const BASE: &str = ".section .text.value,\"ax\"\n.globl value\nvalue:\n bl helper\n .fill 24, 1, 0\n mov w0, #42\n ret\n";
    const EDIT: &str = ".section .text.value,\"ax\"\n.globl value\nvalue:\n bl helper\n .fill 24, 1, 0\n mov w0, #43\n ret\n";
    compile("value.s", BASE);
    compile(
        "main.s",
        ".globl helper\nhelper: ret\n.globl _start\n_start:\n bl value\n mov w8, #93\n svc #0\n",
    );
    let exe = t.path("out");
    let link = || {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--incremental", "--stats", "-o"])
            .arg(&exe)
            .arg(t.path("value.o"))
            .arg(t.path("main.o"))
            .output()
            .unwrap()
    };
    let first = link();
    assert!(first.status.success());
    compile("value.s", EDIT);
    let second = link();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        relink_verdict(&second),
        "patch",
        "same-size AArch64 edit should patch:\n{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .arg(t.path("value.o"))
        .arg(t.path("main.o"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );
}

#[test]
fn aarch64_incremental_moved_instruction_relocation_falls_back() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if Command::new("clang")
        .arg("--version")
        .output()
        .map_or(true, |o| !o.status.success())
    {
        eprintln!("skipping: clang not available");
        return;
    }
    // Moving a BL changes an instruction-encoded CALL26 relocation. The
    // conservative resize path handles only raw ABS/PREL integer fields;
    // instruction/GOT/TLS encodings must keep taking a full link.
    let t = TestDir::new();
    let compile = |name: &str, src: &str| {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let out = Command::new("clang")
            .args(["-target", "aarch64-linux-gnu", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(s.with_extension("o"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    const BASE: &str =
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n .fill 4, 1, 0\n bl helper\n ret\n";
    const EDIT: &str =
        ".section .text.value,\"ax\"\n.globl value\nvalue:\n .fill 8, 1, 0\n bl helper\n ret\n";
    compile("value.s", BASE);
    compile(
        "main.s",
        ".globl helper\nhelper: ret\n.globl _start\n_start:\n bl value\n mov w8, #93\n svc #0\n",
    );
    let exe = t.path("out");
    let link = || {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "--incremental", "--stats", "-o"])
            .arg(&exe)
            .arg(t.path("value.o"))
            .arg(t.path("main.o"))
            .output()
            .unwrap()
    };
    let first = link();
    assert!(first.status.success());
    compile("value.s", EDIT);
    let second = link();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        relink_verdict(&second),
        "full",
        "moved CALL26 must stay conservative"
    );
    let scratch = t.path("scratch");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--incremental", "-o"])
        .arg(&scratch)
        .arg(t.path("value.o"))
        .arg(t.path("main.o"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        std::fs::read(&scratch).unwrap()
    );
}
