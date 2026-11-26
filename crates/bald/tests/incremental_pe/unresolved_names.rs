//! Edits that add a name nothing defines.
use crate::support::{assemble, link_incremental};
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

/// A full link refuses an undefined external even when no relocation uses
/// it, as `_fltused` is on a compiler's first floating-point use, so a
/// patch leaves it to one rather than write the image.
#[test]
fn a_new_unused_undefined_name_fails_as_a_full_link_does() {
    if !tools() {
        return;
    }
    let t = P::new();
    assemble(&t, "entry", ".text\n.globl entry\nentry: ret\n");
    link_incremental(&t, &["entry.obj"]);
    assemble(&t, "entry", ".text\n.globl entry\nentry: nop\nret\n.globl _fltused\n");
    let symbols = Command::new("llvm-nm").arg(t.path("entry.obj")).output().unwrap();
    assert!(String::from_utf8_lossy(&symbols.stdout).contains("U _fltused"));
    let output = Command::new(bald_executable())
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/nodefaultlib",
            "/entry:entry",
            "/subsystem:console",
            "/opt:noref",
            "/safeseh:no",
            "/machine:x64",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .arg(t.path("entry.obj"))
        .env("BALD_CACHE", t.path("app.cache"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && stderr.contains("undefined symbol `_fltused`"), "{stderr}");
    assert!(stderr.contains("a changed object needs a name nothing defines"), "{stderr}");
}
