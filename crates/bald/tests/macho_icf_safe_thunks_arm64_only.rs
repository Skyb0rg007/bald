//! ld64.lld accepts `--icf=safe_thunks` only for arm64 targets.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn macho_icf_safe_thunks_is_refused_off_arm64() {
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(["-flavor", "darwin", "-arch", "x86_64", "-platform_version", "macos", "13", "13", "--icf=safe_thunks"])
        .args(["missing.o", "-o", "/dev/null"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && stderr.contains("--icf=safe_thunks is only supported on arm64 targets"), "{stderr}");
}
