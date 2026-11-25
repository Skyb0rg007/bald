//! clang's `powerpc64-linux-gnu` objects leave the ABI bits of e_flags at 0
//! but call through ELFv1 `.opd` descriptors. ld.lld links them as ELFv2,
//! so every call and the entry point land in descriptor data and the
//! program crashes. LLD-mode bald did the same; it now refuses them as it
//! refuses declared ELFv1, while GNU mode infers ELFv1 as GNU ld does.
use std::process::Command;

#[test]
fn abi_zero_descriptor_objects_are_refused_in_lld_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("a.c"), "int g(int x) { return x + 1; }\nint _start(void) { return g(1); }\n").unwrap();
    let Ok(status) = Command::new("clang")
        .args(["--target=powerpc64-linux-gnu", "-O1", "-ffreestanding", "-c", "-o"])
        .arg(path("a.o"))
        .arg(path("a.c"))
        .status()
    else {
        return;
    };
    if !status.success() {
        return;
    }
    let link = |personality: &str, extra: &[&str]| {
        Command::new(bald_test_support_base::bald_executable())
            .args([personality, "-static", "-o"])
            .arg(path("out"))
            .args(extra)
            .arg(path("a.o"))
            .output()
            .unwrap()
    };
    let lld = link("--personality=lld", &[]);
    let stderr = String::from_utf8_lossy(&lld.stderr);
    assert!(!lld.status.success());
    assert!(stderr.contains("ELFv1"), "{stderr}");
    let gnu = link("--personality=gnu", &[]);
    assert!(gnu.status.success(), "{}", String::from_utf8_lossy(&gnu.stderr));
    // A relocatable link keeps the object as LLD has it.
    let partial = link("--personality=lld", &["-r"]);
    assert!(partial.status.success(), "{}", String::from_utf8_lossy(&partial.stderr));
}
