//! ld64 and ld64.lld warn "directory not found for option -L…" (and -F)
//! for a search directory that exists neither under a -syslibroot nor as
//! given, so `-fatal_warnings` fails such a link. ld64 never warns about
//! /usr/local/lib, which clang passes to every link.
use std::process::Command;

#[test]
fn missing_search_directories_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let object = dir.path().join("m.o");
    std::fs::write(dir.path().join("m.c"), "int f(void) { return 1; }\n").unwrap();
    let Ok(status) = Command::new("clang")
        .args(["--target=arm64-apple-macos13", "-c", "-o"])
        .arg(&object)
        .arg(dir.path().join("m.c"))
        .status()
    else {
        return;
    };
    if !status.success() {
        return;
    }
    let link = |extra: &[&str]| {
        Command::new(bald_test_support_base::bald_executable())
            .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dylib"])
            .args(["-undefined", "dynamic_lookup", "-L/nonexistent-dir", "-F/nonexistent-fw", "-o"])
            .arg(dir.path().join("libm.dylib"))
            .arg(&object)
            .args(extra)
            .output()
            .unwrap()
    };
    let output = link(&[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("directory not found for option -L/nonexistent-dir"), "{stderr}");
    assert!(stderr.contains("directory not found for option -F/nonexistent-fw"), "{stderr}");
    assert!(!link(&["-fatal_warnings"]).status.success());

    // A host directory missing from the -syslibroot, and clang's default.
    let root = tempfile::tempdir().unwrap();
    let host = dir.path().to_str().unwrap();
    let quiet = Command::new(bald_test_support_base::bald_executable())
        .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dylib"])
        .args(["-undefined", "dynamic_lookup", "-syslibroot"])
        .arg(root.path())
        .args([&format!("-L{host}"), &format!("-F{host}"), "-L/usr/local/lib", "-o"])
        .arg(dir.path().join("libquiet.dylib"))
        .arg(&object)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&quiet.stderr);
    assert!(quiet.status.success() && !stderr.contains("directory not found"), "{stderr}");
}
