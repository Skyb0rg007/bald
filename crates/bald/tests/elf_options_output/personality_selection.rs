//! ELF links behave as LLD unless the caller asks for GNU ld: the
//! `--personality=` option first, then the names `ld.lld` and `ld.bfd`, then
//! `BALD_PERSONALITY`. Two archives providing a name a later member needs
//! tell the two apart: LLD takes the first provider on the command line;
//! GNU ld has passed that archive and takes the one after the member.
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

/// A link of `t`'s inputs, in order, by `program`, with `BALD_PERSONALITY`
/// set to `env` or removed.
fn link(t: &TestDir, program: &Path, env: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(program);
    match env {
        Some(value) => command.env("BALD_PERSONALITY", value),
        None => command.env_remove("BALD_PERSONALITY"),
    };
    command.args(["-static", "-o"]).arg(t.path("out")).args(args).args(&t.objects).output().expect("run bald")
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
fn generic_names_default_to_lld() {
    let Some(t) = two_providers() else { return };
    assert!(behaves_as_lld(&t, &link(&t, &bald_executable(), None, &[])));
    assert!(behaves_as_lld(&t, &link(&t, &alias(&t, "ld"), None, &[])));
}

#[test]
fn the_environment_selects_gnu_for_generic_names() {
    let Some(t) = two_providers() else { return };
    assert!(!behaves_as_lld(&t, &link(&t, &bald_executable(), Some("gnu"), &[])));
    assert!(!behaves_as_lld(&t, &link(&t, &alias(&t, "ld"), Some("gnu"), &[])));
    assert!(behaves_as_lld(&t, &link(&t, &bald_executable(), Some("lld"), &[])));
}

#[test]
fn explicit_names_override_the_environment() {
    let Some(t) = two_providers() else { return };
    assert!(behaves_as_lld(&t, &link(&t, &alias(&t, "ld.lld"), Some("gnu"), &[])));
    assert!(!behaves_as_lld(&t, &link(&t, &alias(&t, "ld.bfd"), Some("lld"), &[])));
    assert!(!behaves_as_lld(&t, &link(&t, &alias(&t, "x86_64-linux-gnu-ld.bfd"), None, &[])));
}

#[test]
fn the_option_overrides_names_and_the_environment() {
    let Some(t) = two_providers() else { return };
    assert!(!behaves_as_lld(&t, &link(&t, &bald_executable(), Some("lld"), &["--personality=gnu"])));
    assert!(behaves_as_lld(&t, &link(&t, &bald_executable(), Some("gnu"), &["--personality=lld"])));
    assert!(behaves_as_lld(&t, &link(&t, &alias(&t, "ld.bfd"), None, &["--personality=lld"])));
    assert!(!behaves_as_lld(&t, &link(&t, &alias(&t, "ld.lld"), None, &["--personality=gnu"])));
}

#[test]
fn unknown_personalities_are_errors() {
    let Some(t) = two_providers() else { return };
    for (env, args, expected) in [
        (None, &["--personality=bfd"][..], "expected 'gnu' or 'lld'"),
        (Some("gold"), &[][..], r#"invalid BALD_PERSONALITY="gold": expected gnu or lld"#),
        (Some("GNU"), &[][..], r#"invalid BALD_PERSONALITY="GNU": expected gnu or lld"#),
        (Some(""), &[][..], "BALD_PERSONALITY is empty"),
    ] {
        let output = link(&t, &bald_executable(), env, args);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
}
