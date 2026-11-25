//! lld-link reports every undefined symbol before failing; bald stopped at
//! the first, so fixing one only revealed the next.
use std::process::Command;

#[test]
fn all_undefined_symbols_are_reported() {
    if Command::new("clang").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("u.c"), "int a(void); int b(void); int start(void) { return a() + b(); }\n").unwrap();
    let status = Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-c", "-o"])
        .arg(path("u.obj"))
        .arg(path("u.c"))
        .status()
        .unwrap();
    assert!(status.success());
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["-flavor", "link", "/nodefaultlib", "/entry:start", "/subsystem:console"])
        .arg(path("u.obj"))
        .arg(format!("/out:{}", path("u.exe").display()))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("undefined symbol `a`") && stderr.contains("undefined symbol `b`"), "{stderr}");
}
