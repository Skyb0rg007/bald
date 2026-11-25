#![cfg(target_os = "linux")]
//! Round-13 audit of hardening/mitigation link features (CET, BTI/PAC/GCS,
//! retpolines, RELRO/BIND_NOW, stack protector, kernel-style sites sections)
//! against GNU ld 2.44 and the pinned LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

/// Severity: wrong-output. Input: compiler-generated (any AArch64 object
/// without a GCS property note, e.g. `clang --target=aarch64-linux-gnu -c`,
/// linked with `-fuse-ld=lld -Wl,-z,gcs-report=error`, the guard a build uses
/// to make sure every object is GCS-marked).
///
/// LLD 23 checks `-z gcs-report=` on every object whatever `-z gcs=` says
/// (default `implicit`): an input lacking GNU_PROPERTY_AARCH64_FEATURE_1_GCS
/// is reported ("-z gcs-report: file does not have
/// GNU_PROPERTY_AARCH64_FEATURE_1_GCS property"), and `=error` fails the
/// link. bald's ld.lld personality applies GNU ld's rule (objects are checked
/// only under `-z gcs=always`, `crates/bald-gnu-properties/src/lib.rs`
/// `if aarch64 { ... match cet.gcs ... }`), so it links silently and writes an
/// output without GCS marking: the guard never fires (and `=warning` prints
/// nothing).
#[test]
fn lld_gcs_report_checks_objects_without_z_gcs_always() {
    if !have("llvm-mc") {
        eprintln!("skipping: llvm-mc not found");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let obj = dir.path().join("s.o");
    let mut mc = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple=aarch64-linux-gnu", "-o"])
        .arg(&obj)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("run llvm-mc");
    {
        use std::io::Write as _;
        let stdin = mc.stdin.as_mut().expect("stdin");
        stdin.write_all(b".text\n.globl _start\n_start: ret\n").expect("write asm");
    }
    assert!(mc.wait().expect("llvm-mc").success());
    let link = |program: &Path, extra: &[&str], out: &str| {
        let mut cmd = Command::new(program);
        cmd.env("BALD_CACHE", "0");
        cmd.args(extra).args(["-z", "gcs-report=error"]).arg(&obj).arg("-o").arg(dir.path().join(out));
        cmd.output().expect("run linker")
    };
    let reference = reference_lld_path(Flavor::LdLld);
    if reference.exists() {
        let out = link(&reference, &[], "ref");
        assert!(!out.status.success(), "LLD 23 is expected to refuse the link");
    }
    let out = link(&bald_executable(), &["-flavor", "gnu"], "bald");
    assert!(
        !out.status.success(),
        "bald ld.lld accepted `-z gcs-report=error` with an object lacking the GCS property (LLD 23 refuses):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("s.o") && stderr.contains("GCS"), "{stderr}");
}
