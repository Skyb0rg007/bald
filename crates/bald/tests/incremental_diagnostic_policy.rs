//! Full and warm links must issue the same warnings under the same policy.
use bald_test_support_incremental::{compile_asm, fixture, link};

fn warning_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| line.contains("warning:"))
        .collect()
}

fn exercise(color: bool) {
    let temp = fixture();
    let dir = temp.path();
    let mut args = vec![
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "--warn-execstack",
        "-e",
        "_start",
        "edit.o",
    ];
    if color {
        args.push("--color-diagnostics=always");
    }
    for value in [7, 8, 9] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "edit",
            &format!(
                ".text\n.globl _start\n_start:mov ${value},%edi;mov $60,%eax;syscall\n.section .note.GNU-stack,\"x\",@progbits\n"
            ),
        );
        let changed = link(dir, &args, false);
        assert_eq!(warning_lines(&changed).len(), 1, "{changed}");
        if value != 7 {
            assert!(changed.contains("patch-link:"), "{changed}");
        }
        let null = link(dir, &args, false);
        assert!(null.contains("null-link:"), "{null}");
        assert_eq!(warning_lines(&changed), warning_lines(&null));
        if color {
            assert!(warning_lines(&null)[0].contains("\x1b[1;35m"));
        }
    }
}

#[test]
fn ordinary_layout_warnings_survive_null_and_patch_links() {
    exercise(false);
}

#[test]
fn replay_respects_diagnostic_color_policy() {
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "edit",
        ".text\n.globl _start\n_start:call foo;mov $60,%eax;xor %edi,%edi;syscall\n",
    );
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "defs",
        ".text\n.globl foo\nfoo:ret\n.section .gnu.warning.foo\n.asciz \"use another function\"\n",
    );
    let args = &[
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "--color-diagnostics=always",
        "-e",
        "_start",
        "edit.o",
        "defs.o",
    ];
    let full = link(dir, args, false);
    assert_eq!(warning_lines(&full).len(), 1, "{full}");
    let null = link(dir, args, false);
    assert!(null.contains("null-link:"), "{null}");
    assert_eq!(warning_lines(&full), warning_lines(&null));
    assert!(warning_lines(&null)[0].contains("\x1b[1;35m"));
}
