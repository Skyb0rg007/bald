#![cfg(target_os = "linux")]
//! A strong undefined symbol of non-default visibility: lld says
//! "undefined hidden symbol: p" and names the referrer; GNU ld says
//! "hidden symbol `p' isn't defined".

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn undefined_non_default_visibility_is_worded_per_personality() {
    let dir = std::env::temp_dir().join(format!("bald-undefined-visibility-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.s"), ".globl _start\n_start: call p@PLT\n.protected p\n").unwrap();
    assert!(Command::new("as").current_dir(&dir).args(["p.s", "-o", "p.o"]).status().unwrap().success());
    let stderr = |personality: &str| {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args([personality, "-shared", "p.o", "-o", "out.so"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let lld = stderr("--personality=lld");
    assert!(lld.contains("undefined protected symbol: p\n>>> referenced by p.o"), "{lld}");
    let gnu = stderr("--personality=gnu");
    assert!(gnu.contains("protected symbol `p' isn't defined"), "{gnu}");
}
