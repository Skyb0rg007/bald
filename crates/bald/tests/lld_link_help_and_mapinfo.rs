//! lld-link prints its help for `/?`, `-?`, `/help` and `-help` in any case,
//! and takes `/mapinfo:` with any value, acting only on `exports`. bald
//! rejected the help switches as unknown options and refused other
//! `/mapinfo` values.
use std::process::Command;

fn bald(args: &[&str]) -> std::process::Output {
    Command::new(bald_test_support_base::bald_executable()).args(["-flavor", "link"]).args(args).output().unwrap()
}

#[test]
fn help_switches_and_mapinfo_values_are_accepted() {
    for switch in ["/?", "-?", "/help", "-help", "/HELP"] {
        let output = bald(&[switch]);
        assert!(output.status.success(), "{switch}: {}", String::from_utf8_lossy(&output.stderr));
        assert!(!output.stdout.is_empty(), "{switch}");
    }
    if Command::new("clang").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("w.c"), "int start(void) { return 0; }\n").unwrap();
    let status = Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-c", "-o"])
        .arg(path("w.obj"))
        .arg(path("w.c"))
        .status()
        .unwrap();
    assert!(status.success());
    let object = path("w.obj");
    let out = format!("/out:{}", path("w.exe").display());
    let output = bald(&[
        object.to_str().unwrap(),
        "/entry:start",
        "/subsystem:console",
        "/nodefaultlib",
        &out,
        "/mapinfo:bogus",
    ]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}
