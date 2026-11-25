#![cfg(target_os = "linux")]
//! GNU ld 2.44 warns "privileged spec version 1.9.1 can not be linked with
//! other spec versions" when the abandoned 1.9.1 privileged spec meets
//! another version in `.riscv.attributes`. bald merged them silently.
use std::process::Command;

fn object(dir: &std::path::Path, name: &str, version: (u32, u32, u32)) -> std::path::PathBuf {
    let source = dir.join(format!("{name}.s"));
    let (major, minor, revision) = version;
    std::fs::write(
        &source,
        format!(
            ".attribute arch, \"rv64i2p1\"\n.attribute priv_spec, {major}\n.attribute priv_spec_minor, {minor}\n\
             .attribute priv_spec_revision, {revision}\n.text\nret\n"
        ),
    )
    .unwrap();
    let object = dir.join(format!("{name}.o"));
    let status = Command::new("riscv64-linux-gnu-as").arg(&source).arg("-o").arg(&object).status().unwrap();
    assert!(status.success());
    object
}

#[test]
fn abandoned_priv_spec_mixtures_warn() {
    if Command::new("riscv64-linux-gnu-as").arg("--version").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let new = object(dir.path(), "e", (1, 11, 0));
    let newer = object(dir.path(), "g", (1, 12, 0));
    let old = object(dir.path(), "p", (1, 9, 1));
    let warning = "privileged spec version 1.9.1 can not be linked with other spec versions";
    for (inputs, warns) in [([&new, &old], true), ([&old, &newer], true), ([&new, &newer], false)] {
        let output = Command::new(bald_test_support_base::bald_executable())
            .args(["--personality=gnu", "-r", "-o"])
            .arg(dir.path().join("out.o"))
            .args(inputs)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(stderr.contains(warning), warns, "{inputs:?}: {stderr}");
    }
}
