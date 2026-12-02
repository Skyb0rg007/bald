use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

/// Ld64.lld 23 rejects unbalanced lazy-object brackets exactly as
/// ld.lld does: `ld64.lld ... m.o --end-lib` fails with "stray --end-lib" and
/// `--start-lib --start-lib` with "nested --start-lib".
#[test]
fn a34_args_08_ld64_lld_rejects_unbalanced_lib_brackets() {
    let dir = tempfile::tempdir().unwrap();
    for (brackets, expected) in [
        (&["--end-lib"][..], "stray --end-lib"),
        (&["--start-lib", "--start-lib", "--end-lib"][..], "nested --start-lib"),
    ] {
        let output = Command::new(bald_bfd_executable())
            .current_dir(dir.path())
            .env("BALD_CACHE", "0")
            .args(["-flavor", "darwin", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-dylib"])
            .args(brackets)
            .args(["missing.o", "-o", "out.dylib"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(expected), "{brackets:?}: {stderr}");
    }
}

/// Ld64's Options::checkIllegalOptionCombinations (ld64
/// Options.cpp) refuses a `-stack_size` that is not a multiple of the
/// segment alignment ("-stack_size must be multiple of segment alignment
/// (16KB)" on arm64), one above 512MB on arm64, and any `-stack_size` for a
/// dylib; ld64.lld 23 does not implement the option and ignores it ("not yet
/// implemented") rather than write it.
#[test]
fn a34_args_24_macho_stack_size_is_validated_like_ld64() {
    if !bald_test_support_macho::macho::have_arm64_clang() {
        eprintln!("skipping: no arm64 clang");
        return;
    }
    let t = bald_test_support_macho::macho::Md::new();
    let main = t.cc("main.c", "int main(void) { return 0; }\n");
    let tbd = t.path("libSystem.tbd");
    std::fs::write(
        &tbd,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\n\
         exports:\n  - targets: [ arm64-macos ]\n    symbols: [ dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    let link = |size: &str| {
        bald_test_support_macho::macho::link_command()
            .env("BALD_CACHE", "0")
            .arg(&main)
            .arg(&tbd)
            .args(["-stack_size", size, "-o"])
            .arg(t.path("main"))
            .output()
            .unwrap()
    };
    let aligned = link("0x100000");
    assert!(aligned.status.success(), "{}", String::from_utf8_lossy(&aligned.stderr));
    for size in ["0x100001", "0x40000000"] {
        assert!(!link(size).status.success(), "-stack_size {size} was accepted");
    }
}
