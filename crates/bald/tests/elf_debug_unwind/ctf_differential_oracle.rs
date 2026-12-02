#![cfg(target_os = "linux")]
//! Differential CTF graph and binding checks use GNU libctf only in the oracle.

use std::path::Path;
use std::process::Command;

use bald_test_support_base::bald_bfd_executable;

#[test]
fn native_ctf_matches_gnu_without_loading_libctf() {
    run_script("test-native-ctf.py");
}

#[test]
fn native_ctf_budget_overrides_and_archive_models() {
    run_script("test-native-ctf-limits.py");
}

fn run_script(name: &str) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts").join(name);
    // The scripts keep a copy of bald in their work directory: remove it
    // unless the run fails.
    let work = tempfile::Builder::new().prefix("bald-native-ctf-").tempdir().unwrap();
    let output = match Command::new("python3")
        .arg(script)
        .arg("--bald")
        .arg(bald_bfd_executable())
        .arg("--work")
        .arg(work.path())
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping native CTF differential: python3 unavailable");
            return;
        }
        Err(error) => panic!("start CTF differential: {error}"),
    };
    let diagnostics = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    if output.status.code() == Some(77) {
        eprintln!("{diagnostics}");
        return;
    }
    if !output.status.success() {
        panic!("native CTF differential failed; artifacts in {}:\n{diagnostics}", work.keep().display());
    }
}
