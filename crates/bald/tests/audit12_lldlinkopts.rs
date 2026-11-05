//! Round-12 lld-link option sweep: every lld-link (LLD 23) option real MSVC,
//! clang-cl, Chromium, Rust and UEFI builds pass, compared with the pinned
//! reference lld-link on the same inputs.
#![cfg(target_os = "linux")]

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, tools};
use std::process::Command;

/// Severity: rejection. Input: compiler-generated (a freestanding clang
/// `x86_64-pc-windows-msvc` object; the command line is the shape of
/// Chromium's Windows cross-build from Linux, whose link rule passes
/// `/WX` for fatal linker warnings and a response file read with
/// `--rsp-quoting=posix`).
/// lld-link takes its joined double-dash options (`--rsp-quoting=`,
/// `--color-diagnostics=`, `--time-trace=`) as options (Options.td lists
/// them as `Joined<["--"], ...>`), silently, so `/WX` links pass. bald's
/// COFF option table matches `--name=value` spellings only for GNU drivers
/// (`lookup()` in bald-driver-options sets `long_equals` only when not
/// COFF): it still applies the POSIX quoting, but first warns "ignoring
/// unknown argument '--rsp-quoting=posix'", and under `/WX` that warning
/// fails the link that lld-link completes.
#[test]
fn joined_double_dash_options_do_not_warn_under_wx() {
    if !tools() {
        eprintln!("skipping: clang or llvm-readobj missing");
        return;
    }
    let t = P::new();
    let object = t.cc("main.c", "int mainCRTStartup(void) { return 0; }\n");
    // A POSIX-quoted response file, as Chromium's toolchain writes it on a
    // Linux host: the quoted output path holds a space.
    let rsp = t.path("link.rsp");
    std::fs::write(
        &rsp,
        format!(
            "'{}' /entry:mainCRTStartup /subsystem:console /nodefaultlib '/out:{}'\n",
            object.display(),
            t.path("out dir.exe").display()
        ),
    )
    .unwrap();
    // Every link reads the file with `--rsp-quoting=posix`; the probed
    // option (the same one again, or another joined `--` option) follows.
    for option in ["--rsp-quoting=posix", "--color-diagnostics=never", "--time-trace-granularity=500"] {
        let link = |mut command: Command| {
            let _ = std::fs::remove_file(t.path("out dir.exe"));
            let output = command
                .current_dir(t.dir.path())
                .env("BALD_CACHE", "0")
                .args(["/WX", "--rsp-quoting=posix"])
                .arg(format!("@{}", rsp.display()))
                .arg(option)
                .output()
                .unwrap();
            (
                output.status.success() && t.path("out dir.exe").exists(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };
        let (reference_ok, reference_err) = link(reference_lld(Flavor::LldLink));
        assert!(reference_ok, "reference lld-link rejected {option}: {reference_err}");
        let (bald_ok, bald_err) = link(bald_as_lld_link(t.dir.path()));
        assert!(bald_ok, "bald fails a /WX link with {option}, which lld-link accepts silently: {bald_err}");
    }
}
