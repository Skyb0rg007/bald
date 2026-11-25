//! ld64 and ld64.lld skip an input with no code for the target
//! architecture, warning: a universal file without the target's slice, a
//! 32-bit object, and (silently, in ld64.lld) a thin dylib for another
//! CPU. bald refused all three. `-arch_errors_fatal` still refuses them.
use std::path::{Path, PathBuf};
use std::process::Command;

fn clang(dir: &Path, target: &str, name: &str) -> Option<PathBuf> {
    let out = dir.join(name);
    let status = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-c", "-o"])
        .arg(&out)
        .arg(dir.join("m.c"))
        .status()
        .ok()?;
    status.success().then_some(out)
}

/// A universal file holding just `slice`.
fn universal(dir: &Path, slice: &Path, cputype: u32, subtype: u32) -> PathBuf {
    let body = std::fs::read(slice).unwrap();
    let mut data = Vec::new();
    for word in [0xcafe_babeu32, 1, cputype, subtype, 4096, body.len() as u32, 12] {
        data.extend_from_slice(&word.to_be_bytes());
    }
    data.resize(4096, 0);
    data.extend_from_slice(&body);
    let out = dir.join("fat.o");
    std::fs::write(&out, data).unwrap();
    out
}

#[test]
fn inputs_for_other_architectures_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("m.c"), "int f(void) { return 1; }\n").unwrap();
    let (Some(main), Some(i386), Some(x86)) = (
        clang(d, "arm64-apple-macos13", "main.o"),
        clang(d, "i386-apple-macos10.13", "m32.o"),
        clang(d, "x86_64-apple-macos13", "mx.o"),
    ) else {
        return;
    };
    let fat = universal(d, &x86, 0x0100_0007, 3);
    let link = |input: &Path, extra: &[&str]| {
        Command::new(bald_test_support_base::bald_executable())
            .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-dylib"])
            .args(["-undefined", "dynamic_lookup", "-o"])
            .arg(d.join("out.dylib"))
            .arg(&main)
            .arg(input)
            .args(extra)
            .output()
            .unwrap()
    };
    for (input, warning) in [
        (&i386, "m32.o has architecture i386 which is incompatible with target architecture arm64"),
        (&fat, "fat.o: ignoring file because it is universal (x86_64) but does not contain the arm64 architecture"),
    ] {
        let output = link(input, &[]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(warning), "{stderr}");
        assert!(!link(input, &["-arch_errors_fatal"]).status.success());
    }
}
