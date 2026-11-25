#![cfg(target_os = "linux")]
//! GNU ld gives AArch64 PLT entries a `bti c` only in position-dependent
//! executables (`bfd_link_pde`); a BTI PIE, like a shared library, keeps
//! 16-byte entries and only PLT0 starts with `bti c`. GNU-mode bald padded
//! PIE entries too, which moved every PLT address.
use std::process::Command;

const PROGRAM: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.word 4, 16, 5\n.asciz \"GNU\"\n\
    .word 0xc0000000, 4, 1, 0\n.text\n.globl _start\n.type _start,%function\n_start:\n bti c\n bl ext1\n bl ext2\n ret\n";
const LIBRARY: &str = ".globl ext1, ext2\n.type ext1,%function\n.type ext2,%function\next1: ret\next2: ret\n";

fn plt_size(image: &std::path::Path) -> u64 {
    let output = Command::new("readelf").arg("-SW").arg(image).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| line.contains(" .plt ")).unwrap_or_else(|| panic!("{text}"));
    u64::from_str_radix(line.split_whitespace().skip_while(|f| *f != ".plt").nth(4).unwrap(), 16).unwrap()
}

#[test]
fn pie_plt_entries_take_no_landing_pads() {
    if Command::new("aarch64-linux-gnu-as").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    for (name, source) in [("a", PROGRAM), ("e", LIBRARY)] {
        std::fs::write(path(&format!("{name}.s")), source).unwrap();
        let status = Command::new("aarch64-linux-gnu-as")
            .arg(path(&format!("{name}.s")))
            .arg("-o")
            .arg(path(&format!("{name}.o")))
            .status()
            .unwrap();
        assert!(status.success());
    }
    let bald = |args: &[&str], inputs: &[&str], out: &str| {
        let output = Command::new(bald_test_support_base::bald_executable())
            .args(["--personality=gnu", "-m", "aarch64linux"])
            .args(args)
            .args(inputs.iter().map(|name| path(name)))
            .arg("-o")
            .arg(path(out))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        path(out)
    };
    bald(&["-shared"], &["e.o"], "libe.so");
    // PLT0 is 32 bytes; two entries follow it.
    assert_eq!(plt_size(&bald(&["-pie"], &["a.o", "libe.so"], "pie")), 32 + 2 * 16);
    assert_eq!(plt_size(&bald(&["-pie", "-z", "pac-plt"], &["a.o", "libe.so"], "pac")), 32 + 2 * 24);
    assert_eq!(plt_size(&bald(&[], &["a.o", "libe.so"], "pde")), 32 + 2 * 24);
}
