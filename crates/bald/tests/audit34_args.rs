//! Audit 34 (ARGS): whole-driver option decisions that differ from the
//! reference linkers.
use bald_test_support_base::bald_executable;
use std::process::Command;

/// Severity: wrong-output (an invalid ld64.lld command line is accepted).
/// Reference: ld64.lld 23 rejects unbalanced lazy-object brackets exactly as
/// ld.lld does: `ld64.lld ... m.o --end-lib` fails with "stray --end-lib" and
/// `--start-lib --start-lib` with "nested --start-lib".
/// Repro: `bald -flavor darwin -arch arm64 -platform_version macos 11.0 11.0
/// -dylib m.o --end-lib -o x` links (exit 0).
/// Offender: bald-native-runtime/src/lib.rs run() reports
/// `lld_bracket_error` only when the program is ld.lld.
#[test]
fn a34_args_08_ld64_lld_rejects_unbalanced_lib_brackets() {
    let dir = tempfile::tempdir().unwrap();
    for (brackets, expected) in [
        (&["--end-lib"][..], "stray --end-lib"),
        (&["--start-lib", "--start-lib", "--end-lib"][..], "nested --start-lib"),
    ] {
        let output = Command::new(bald_executable())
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
