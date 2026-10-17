//! Independent edits must retain transformations that cannot observe them.
use std::path::Path;
use std::process::Command;
fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, triple: &str, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-c",
        &format!("{name}.s"),
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, args: &[&str], scratch: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", if scratch { "scratch/out" } else { "out" }])
            .env(
                "BALD_CACHE",
                if scratch {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert!(
        std::fs::read(dir.join("out")).unwrap() == std::fs::read(dir.join("scratch/out")).unwrap(),
        "cached output differs from fresh link"
    );
}
fn relocated(log: &str) -> usize {
    log.split(" bytes; ")
        .nth(1)
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}
#[test]
fn pe_neighbor_edits_reuse_only_the_actual_field() {
    for triple in [
        "x86_64-pc-windows-msvc",
        "i686-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        let args = [
            "--no-fork",
            "--stats",
            "/incremental",
            "/release",
            "/timestamp:0",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            "entry.o",
        ];
        for (i, value) in [7, 9, 11].into_iter().enumerate() {
            let ret = "ret";
            compile(
                dir,
                triple,
                "entry",
                &format!(
                    ".text\n.globl entry\nentry: {ret}\n.section .rdata,\"dr\"\n.rva entry\n.long {value}\n"
                ),
            );
            let log = link(dir, &args, false);
            if i > 0 {
                assert!(relocated(&log) > 0, "{triple}: {log}");
            }
            fresh_equal(dir, &args);
        }
    }
}
#[test]
fn wasm_direct_call_does_not_depend_on_table_base() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    for (name, source) in [
        ("target", "int target(int x){return x+11;}"),
        (
            "fixed",
            "int target(int); int fixed(int x){return target(x);}",
        ),
    ] {
        std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "--target=wasm32",
            "-O1",
            "-c",
            &format!("{name}.c"),
            "-o",
            &format!("{name}.o"),
        ]));
    }
    for (i, base) in ["--table-base=1", "--table-base=2", "--table-base=3"]
        .into_iter()
        .enumerate()
    {
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            base,
            "target.o",
            "fixed.o",
        ];
        let log = link(dir, &args, false);
        if i > 0 {
            assert!(relocated(&log) > 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
