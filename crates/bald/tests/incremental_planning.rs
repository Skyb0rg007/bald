//! Persistent planning must agree with fresh linking after metadata and body edits.
use std::path::Path;
use std::process::{Command, Output};
fn checked(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, triple: &str, file: &str, source: &str) {
    let input = dir.join(format!("{file}.c"));
    std::fs::write(&input, source).unwrap();
    checked(
        Command::new("clang")
            .args([
                "-target",
                triple,
                "-O1",
                "-fPIC",
                "-fno-stack-protector",
                "-c",
            ])
            .arg(input)
            .arg("-o")
            .arg(dir.join(format!("{file}.o")))
            .output()
            .unwrap(),
    );
}
fn link(dir: &Path, shared: bool, scratch: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command.args([
        "--no-fork",
        "--stats",
        "--incremental",
        "--no-relax",
        "--build-id=sha1",
        "--icf=all",
    ]);
    if shared {
        command.arg("-shared");
    } else {
        command.args(["-e", "edit"]);
    }
    command
        .arg(dir.join("fixed.o"))
        .arg(dir.join("edit.o"))
        .arg("-o")
        .arg(dir.join(if scratch { "scratch" } else { "out" }));
    command.env(
        "BALD_CACHE",
        if scratch {
            "0".into()
        } else {
            dir.join("cache").into_os_string()
        },
    );
    checked(command.output().unwrap())
}
#[test]
fn shared_got_and_tls_relocations_reuse_across_unrelated_body_edits() {
    for triple in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        compile(
            dir,
            triple,
            "fixed",
            "volatile int data=7; __thread int tls=11; int fixed(void) { return data + tls; }",
        );
        let source = |n| format!("int edit(int x) {{return x+{n};}}");
        compile(dir, triple, "edit", &source(1));
        link(dir, true, false);
        for value in [2, 3, 1] {
            compile(dir, triple, "edit", &source(value));
            let log = link(dir, true, false);
            assert!(log.contains("incremental replan:"), "{triple}: {log}");
            let relocated = log
                .split(" bytes; ")
                .nth(1)
                .unwrap()
                .split(' ')
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            assert!(relocated > 0, "{triple}: {log}");
            assert!(
                log.contains("incremental resolution: reused 16 groups, rebuilt 0 groups"),
                "{triple}: {log}"
            );
            link(dir, true, true);
            assert_eq!(
                std::fs::read(dir.join("out")).unwrap(),
                std::fs::read(dir.join("scratch")).unwrap(),
                "{triple}"
            );
        }
    }
}
#[test]
fn binding_metadata_changes_invalidate_resolution_and_match_scratch() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "fixed",
        "__attribute__((weak)) int target(void) {return 7;} int fixed(void) {return target();}",
    );
    for (index, source) in [
        "int edit(void) {return 1;}",
        "int target(void) {return 9;} int edit(void) {return target();}",
        "int edit(void) {return 1;}",
    ]
    .iter()
    .enumerate()
    {
        compile(dir, "x86_64-linux-gnu", "edit", source);
        let log = link(dir, false, false);
        if index > 0 {
            assert!(log.contains("incremental resolution:"), "{log}");
            assert!(
                !log.contains("incremental resolution: reused 16 groups, rebuilt 0 groups"),
                "{log}"
            );
        }
        link(dir, false, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap()
        );
    }
}

#[test]
fn macho_range_thunk_side_writes_survive_atom_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let assemble = |name: &str, source: &str| {
        let input = dir.join(format!("{name}.s"));
        std::fs::write(&input, source).unwrap();
        checked(
            Command::new("clang")
                .args(["-target", "arm64-apple-macos11", "-c"])
                .arg(input)
                .arg("-o")
                .arg(dir.join(format!("{name}.o")))
                .output()
                .unwrap(),
        );
    };
    assemble(
        "fixed",
        ".text\n.globl _main\n.p2align 2\n_main: bl _far\n bl _far\n ret\n.zerofill __DATA,__bss,_gap,0x8000000\n.section __FAR,__text,regular,pure_instructions\n.globl _far\n.p2align 2\n_far: b _main\n.subsections_via_symbols\n",
    );
    let source = |n| {
        format!(
            ".text\n.globl _edit\n.p2align 2\n_edit: mov w0, #{n}\nret\n.subsections_via_symbols\n"
        )
    };
    let link = |scratch| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .args([
                "--no-fork",
                "--stats",
                "--incremental",
                "-static",
                "-arch",
                "arm64",
                "-e",
                "_main",
                "-no_uuid",
                "-no_adhoc_codesign",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ])
            .arg(dir.join("fixed.o"))
            .arg(dir.join("edit.o"))
            .arg("-o")
            .arg(dir.join(if scratch { "scratch" } else { "out" }));
        command.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(command.output().unwrap())
    };
    assemble("edit", &source(1));
    link(false);
    for n in [2, 3, 1] {
        assemble("edit", &source(n));
        let log = link(false);
        assert!(log.contains("incremental replan:"), "{log}");
        let relocated = log
            .split(" bytes; ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!(relocated >= 2, "{log}");
        assert!(
            log.contains("incremental definitions: reused 1 groups, rebuilt 0 groups"),
            "{log}"
        );
        assert!(
            log.contains("incremental layout: reused 1 groups, rebuilt 0 groups"),
            "{log}"
        );
        link(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap()
        );
    }
}
