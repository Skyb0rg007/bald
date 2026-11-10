#![cfg(target_os = "linux")]
//! Round-35 audit of the concurrency rewrites (async archive-member
//! recording, recorded merge scans, library-search miss notes, post-ICF
//! link-order walk), compared with the pinned LLD 23.

use std::path::Path;
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn compile(dir: &Path, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).expect("write source");
    let status = Command::new("gcc")
        .current_dir(dir)
        .args(["-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
        .status()
        .expect("run gcc");
    assert!(status.success(), "gcc -c {name}.c failed");
}

/// The `--why-extract=-` report of an `ld.lld` link run by `linker` in `dir`.
fn why_extract(dir: &Path, linker: &Path) -> String {
    let out = Command::new(linker)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(["-o", "out", "-e", "main", "main.o", "lib.a", "--unresolved-symbols=ignore-all", "--why-extract=-"])
        .output()
        .expect("run ld.lld");
    assert!(out.status.success(), "{} failed:\n{}", linker.display(), String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("UTF-8 report")
}

/// Severity: wrong-output. Input: compiler-generated (reduced from a
/// 3000-member archive project linked with `--why-extract`; 10 members
/// were enough to show it).
///
/// LLD extracts archive members depth first: resolving an extracted
/// member's undefined symbols (in symbol-table order) parses each member it
/// extracts at once, and that member's own undefined symbols are resolved
/// before the next symbol of the first. A row is recorded when its
/// extraction completes. With `lib.a` = `p.o` (defines `p`, references
/// `q`), `q.o` (defines `q`), `x.o` (defines `x`, references `p` then `q`)
/// and `main.o` referencing `x`, ld.lld 23 reports
/// `lib.a(p.o) lib.a(q.o) q`, `lib.a(x.o) lib.a(p.o) p`,
/// `main.o lib.a(x.o) x`: `q.o` was pulled by `p.o`, which the recursion
/// reached before `x.o`'s own reference to `q`. bald's ld.lld personality
/// reports `lib.a(x.o) lib.a(q.o) q` (and the rows in pre-order), so the
/// report names the wrong member as the reason `q.o` is linked: a
/// dependency analysis that drops `p.o` because "nothing needs it but `x.o`"
/// is misled. The member order in the output agrees (x, p, q), and bald's
/// wasm-ld personality already reports LLD's `p.o -> q.o` attribution.
/// Likely `crates/bald-resolve-extract/src/engine.rs` (the referrer it
/// records for each `WhyExtract`).
#[test]
fn lld_why_extract_names_the_member_whose_recursive_extraction_pulled_a_shared_dependency() {
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() || !tool_available("gcc") || !tool_available("ar") {
        eprintln!("skipping: needs the reference ld.lld, gcc and ar");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let dir = dir.path();
    compile(dir, "main", "int x(void);\nint main(void) { return x(); }\n");
    compile(dir, "x", "int p(void);\nint q(void);\nint x(void) { return p() + q(); }\n");
    compile(dir, "p", "int q(void);\nint p(void) { return q() + 1; }\n");
    compile(dir, "q", "int q(void) { return 2; }\n");
    // x.o last: p and q are lazy before x.o is extracted.
    let status =
        Command::new("ar").current_dir(dir).args(["rcs", "lib.a", "p.o", "q.o", "x.o"]).status().expect("run ar");
    assert!(status.success(), "ar failed");
    let bald_dir = dir.join("bald");
    std::fs::create_dir(&bald_dir).expect("mkdir");
    let bald_lld = bald_dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).expect("symlink bald as ld.lld");

    let expected = why_extract(dir, &reference);
    assert!(
        expected.lines().any(|line| line == "lib.a(p.o)\tlib.a(q.o)\tq"),
        "ld.lld 23 attributes q.o to p.o:\n{expected}"
    );
    let actual = why_extract(dir, &bald_lld);
    assert_eq!(actual, expected, "bald's --why-extract report differs from ld.lld 23's");
}
