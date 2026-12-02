//! Two archives provide a symbol a later member needs. LLVM takes the first
//! provider on the command line; GNU ld has passed it and takes the next one.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// `liba.a main.o libb.a libc.a`: main needs `middle` (libb), which needs
/// `helper`, defined in both liba (with `from_a`) and libc (with `from_c`).
fn two_providers() -> Option<TestDir> {
    if !elf_x86_64_host() {
        return None;
    }
    let mut t = TestDir::new();
    let flags = ["-ffreestanding", "-fno-pic"];
    let a = t.obj("a.c", "int from_a = 1;\nint helper(void) { return 1; }\n", &flags);
    t.archive("liba.a", &[&a], "rcs");
    t.compile("main.c", "int middle(void);\nvoid _start(void) { middle(); for (;;) {} }\n", &flags);
    let b = t.obj("b.c", "int helper(void);\nint middle(void) { return helper(); }\n", &flags);
    t.archive("libb.a", &[&b], "rcs");
    let c = t.obj("c.c", "int from_c = 1;\nint helper(void) { return 3; }\n", &flags);
    t.archive("libc.a", &[&c], "rcs");
    Some(t)
}

fn link(t: &TestDir, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .args(["-static", "-o"])
        .arg(t.path("out"))
        .args(&t.objects)
        .output()
        .expect("run bald")
}

fn alias(t: &TestDir, name: &str) -> PathBuf {
    let path = t.path(name);
    if !path.exists() {
        bald_test_support_base::fs::make_file_link(bald_executable(), &path).expect("link alias");
    }
    path
}

/// Whether the link took lld's provider (`from_a`) rather than GNU ld's (`from_c`).
fn behaves_as_lld(t: &TestDir, output: &Output) -> bool {
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    let symbols = Command::new("nm").arg(t.path("out")).output().expect("run nm");
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    let (a, c) = (symbols.contains(" from_a"), symbols.contains(" from_c"));
    assert!(a != c, "expected exactly one provider:\n{symbols}");
    a
}

#[test]
fn automatic_elf_uses_lld_rules() {
    let Some(t) = two_providers() else { return };
    for program in [&bald_executable(), &alias(&t, "ld")] {
        assert!(behaves_as_lld(&t, &link(&t, program, &[])));
    }
}

#[test]
fn named_flavors_and_aliases_pick_the_drivers_rules() {
    let Some(t) = two_providers() else { return };
    for (name, uses_lld) in [("ld.bfd", false), ("ld.lld", true)] {
        assert_eq!(behaves_as_lld(&t, &link(&t, &alias(&t, name), &[])), uses_lld);
        for flag in ["--flavor", "-flavor"] {
            assert_eq!(behaves_as_lld(&t, &link(&t, &bald_executable(), &[flag, name])), uses_lld);
        }
    }
    assert!(behaves_as_lld(&t, &link(&t, &bald_executable(), &["-flavor", "gnu"])));
    assert!(!behaves_as_lld(&t, &link(&t, &alias(&t, "x86_64-linux-gnu-ld.bfd"), &[])));
}

#[test]
fn removed_and_conflicting_selectors_are_errors() {
    let Some(t) = two_providers() else { return };
    for (args, expected) in [
        (&["--personality=gnu"][..], "--personality was removed"),
        (&["-flavor", "ld.bfd", "-flavor", "ld.lld"], "may only be specified once"),
        (&["--flavor", "ld.bfd", "-flavor", "ld.lld"], "may only be specified once"),
        (&["-flavor", "ld.bfd", "--flavor", "ld.lld"], "may only be specified once"),
        (&["--no-fork", "--flavor", "ld.bfd"], "must be the first option"),
        (&["--flavor", "gold"], "unknown --flavor"),
        (&["-flavor", "gold"], "unknown -flavor"),
    ] {
        let output = link(&t, &bald_executable(), args);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
}
