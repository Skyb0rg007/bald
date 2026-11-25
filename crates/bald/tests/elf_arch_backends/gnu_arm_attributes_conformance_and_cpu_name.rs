//! GNU ld 2.44's ARM attribute merge keeps `Tag_conformance` only while
//! every input claims the same version, and fills in an empty
//! `Tag_CPU_name` from the merged architecture ("ARM v7") once some input
//! has named a CPU. GNU-mode bald kept any input's conformance claim and
//! never made up a CPU name.
use std::process::Command;

fn attributes(path: &std::path::Path) -> String {
    let output = Command::new("llvm-readelf").arg("-A").arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn conformance_and_cpu_name_merge_as_in_gnu_ld() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let compile = |name: &str, march: &str, file: &str, source: &str| {
        std::fs::write(path(file), source).unwrap();
        Command::new("clang")
            .args(["--target=arm-none-eabi", &format!("-march={march}"), "-mfloat-abi=soft", "-O1", "-c", "-o"])
            .arg(path(name))
            .arg(path(file))
            .status()
            .is_ok_and(|status| status.success())
    };
    if Command::new("llvm-readelf").arg("--version").output().is_err()
        || !compile("v7.o", "armv7-a", "v7.c", "int f(int x) { return x + 1; }\n")
        || !compile("v6.o", "armv6", "v6.c", "int h(int x) { return x * 3; }\n")
        || !compile("v7b.o", "armv7-a", "v7b.c", "int k(int x) { return x - 1; }\n")
        || !compile("plain.o", "armv7-a", "plain.s", ".eabi_attribute 6, 10\n.text\n.globl g\ng: bx lr\n")
    {
        return;
    }
    let link = |inputs: &[&str], out: &str| {
        let output = Command::new(bald_test_support_base::bald_executable())
            .args(["--personality=gnu", "-r", "-o"])
            .arg(path(out))
            .args(inputs.iter().map(|name| path(name)))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        attributes(&path(out))
    };
    assert!(attributes(&path("v7.o")).contains("conformance"));
    for order in [["v7.o", "plain.o"], ["plain.o", "v7.o"]] {
        assert!(!link(&order, "c.o").contains("conformance"), "{order:?}");
    }
    assert!(link(&["v7.o", "v7b.o"], "same.o").contains("conformance"));
    for order in [["v7.o", "v6.o"], ["v6.o", "v7.o"]] {
        assert!(link(&order, "n.o").contains("Value: ARM v7"), "{order:?}");
    }
}
