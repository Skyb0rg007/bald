#![cfg(target_os = "linux")]
//! lld's symbol-ordering warnings name the file behind each symbol:
//! `abs.o: unable to order absolute symbol`, `o.o: unable to order
//! undefined symbol`, `libsh.so: unable to order shared symbol`. bald left
//! out the files, and called a shared library's symbol missing.
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};

#[test]
fn ordering_warnings_name_their_files() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib =
        t.obj("sh.s", ".globl shfn\n.type shfn,@function\nshfn: ret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let library = t.path("libsh.so");
    t.link_ok(&["--personality=lld", "-shared", lib.to_str().unwrap(), "-o", library.to_str().unwrap()]);
    let main =
        t.obj("o.s", ".globl _start\n_start: call undef_fn@PLT\nret\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let absolute = t.obj("abs.s", ".globl absy\nabsy = 0x1234\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let order = t.path("order.txt");
    std::fs::write(&order, "undef_fn\nabsy\nshfn\n").unwrap();
    let output = std::process::Command::new(bald_test_support_base::bald_executable())
        .current_dir(t.path("x").parent().unwrap())
        .args(["--personality=lld", "-o", "out", "--unresolved-symbols=ignore-all"])
        .args([main.as_path(), absolute.as_path(), library.as_path()])
        .arg(format!("--symbol-ordering-file={}", order.display()))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    for warning in [
        "o.o: unable to order undefined symbol: undef_fn",
        "abs.o: unable to order absolute symbol: absy",
        "libsh.so: unable to order shared symbol: shfn",
    ] {
        assert!(stderr.lines().any(|line| line.ends_with(warning)), "{warning}: {stderr}");
    }
}
