//! lld-link's `-output-def:` leaves forwarded exports unmarked: they have no
//! symbol to classify. bald classified them by their RVA, which points at
//! the forwarder string in `.edata`, and so wrote them as `DATA`. A `.def`
//! `SECTIONS` directive in lld-link mode was also reported with a Rust
//! debug value instead of its name.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn forwarders_are_not_data_and_directives_are_named() {
    if !available("clang") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("d.c"), "int f1(void) { return 1; }\n").unwrap();
    let status = Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-c", "-o"])
        .arg(path("d.obj"))
        .arg(path("d.c"))
        .status()
        .unwrap();
    assert!(status.success());
    let link = |def: &str| {
        std::fs::write(path("x.def"), def).unwrap();
        Command::new(bald_executable())
            .args(["-flavor", "link", "/dll", "/noentry", "/nodefaultlib"])
            .arg(path("d.obj"))
            .arg(format!("/def:{}", path("x.def").display()))
            .arg(format!("-output-def:{}", path("out.def").display()))
            .arg(format!("/out:{}", path("d.dll").display()))
            .output()
            .unwrap()
    };
    let output = link("LIBRARY d.dll\nEXPORTS\n f1\n fwd = kernel32.Sleep\n fwd2 = kernel32.#5\n");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let def = std::fs::read_to_string(path("out.def")).unwrap();
    assert_eq!(def, "EXPORTS\n    f1 @1\n    fwd @2\n    fwd2 @3\n");
    let output = link("EXPORTS\n f1\nSECTIONS\n .text READ\n");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("unknown directive: SECTIONS"), "{stderr}");
}
