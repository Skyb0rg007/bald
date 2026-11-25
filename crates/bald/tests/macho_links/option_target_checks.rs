//! Mach-O options ld64.lld refuses for the target, or that would make a
//! malformed image.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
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
    assert!(
        !out.status.success() && stderr.contains("--icf=safe_thunks is only supported on arm64 targets"),
        "{stderr}"
    );
}

/// A `-sectcreate` section in `__LINKEDIT` or `__PAGEZERO` would give the
/// image a second segment of that name (a mapped, writable `__PAGEZERO`):
/// refused, as `-segprot __LINKEDIT` already is.
#[test]
fn macho_sectcreate_into_linker_segments_is_refused() {
    let t = TestDir::new();
    let dir = t.dir.path();
    std::fs::write(dir.join("blob"), b"data").unwrap();
    for segment in ["__LINKEDIT", "__PAGEZERO"] {
        let out = Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13", "13"])
            .args(["-sectcreate", segment, "__blob", "blob", "missing.o", "-o", "/dev/null"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains(&format!("cannot add a section to {segment}")), "{stderr}");
    }
}
