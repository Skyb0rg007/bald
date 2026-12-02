#![cfg(target_os = "linux")]
//! Direct GNU libctf constructor and linker checks exercise non-compiler graphs.

use bald_test_support_base::bald_bfd_executable;
use std::path::Path;
use std::process::Command;

#[test]
fn native_ctf_preserves_constructed_graphs_and_compilation_unit_associations() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-native-ctf-graphs.py");
    // The script keeps a copy of bald in its work directory: remove it
    // unless the run fails.
    let work = tempfile::Builder::new().prefix("bald-ctf-graphs-").tempdir().unwrap();
    let output = match Command::new("python3")
        .arg(script)
        .arg("--bald")
        .arg(bald_bfd_executable())
        .arg("--work")
        .arg(work.path())
        .args(["--seeds", "16", "--stop-on-failure"])
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping native CTF graph differential: python3 unavailable");
            return;
        }
        Err(error) => panic!("start CTF graph differential: {error}"),
    };
    let diagnostics = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    if output.status.code() == Some(77) {
        eprintln!("{diagnostics}");
        return;
    }
    if !output.status.success() {
        panic!("native CTF graph differential failed; artifacts in {}:\n{diagnostics}", work.keep().display());
    }
}
