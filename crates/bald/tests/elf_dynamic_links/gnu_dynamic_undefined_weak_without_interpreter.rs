#![cfg(target_os = "linux")]
//! GNU ld says "-z dynamic-undefined-weak ignored" when an executable has
//! no interpreter (`--no-dynamic-linker`, as `-static-pie` passes): its
//! undefined weak symbols resolve to zero at link time. bald ignored the
//! option silently, so `--fatal-warnings` links that GNU ld rejects passed.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn the_option_is_reported_as_ignored() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "nw.s",
        ".weak wk\n.globl _start\n_start: movq wk@GOTPCREL(%rip), %rax\nret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let warning = "-z dynamic-undefined-weak ignored";
    for (args, warns) in [
        (&["-pie", "--no-dynamic-linker"][..], true),
        (&["--no-dynamic-linker"][..], true),
        (&["-pie"][..], false),
        (&["-shared", "--no-dynamic-linker"][..], false),
    ] {
        let mut all = vec!["--personality=gnu", "-z", "dynamic-undefined-weak"];
        all.extend_from_slice(args);
        let (_, output) = t.link(&all);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        assert_eq!(stderr.contains(warning), warns, "{args:?}: {stderr}");
    }
    let fatal = ["-pie", "--no-dynamic-linker", "-z", "dynamic-undefined-weak", "--fatal-warnings"];
    let (_, output) = t.link(&[&["--personality=gnu"][..], &fatal].concat());
    assert!(!output.status.success());
}
