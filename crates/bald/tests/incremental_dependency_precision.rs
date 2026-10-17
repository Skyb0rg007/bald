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

#[test]
fn chroot_proves_rooted_inputs_misses_and_logical_dependency_paths() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("scratch")).unwrap();
    std::fs::create_dir_all(root.join("first")).unwrap();
    std::fs::create_dir_all(root.join("second")).unwrap();
    let root_option = format!("--chroot={}", root.display());
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        &root_option,
        "-e",
        "entry",
        "--dependency-file=deps",
        "/input.o",
        "-L/first",
        "-L/second",
        "-lvalue",
    ];
    compile(
        &root,
        "x86_64-linux-gnu",
        "member",
        ".data\n.globl value\nvalue: .quad 7\n",
    );
    checked(Command::new("llvm-ar").current_dir(&root).args([
        "rcs",
        "second/libvalue.a",
        "member.o",
    ]));
    for (i, add) in [0, 0, 1, 2].into_iter().enumerate() {
        if i != 1 {
            compile(
                &root,
                "x86_64-linux-gnu",
                "input",
                &format!(
                    ".text\n.globl entry\nentry: mov value(%rip),%rax; add ${add},%rax; ret\n"
                ),
            );
        }
        let log = checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .args(args)
                .args(["-o", "/out"])
                .env("BALD_CACHE", dir.join("cache")),
        );
        if i == 1 {
            assert!(log.contains("null-link:"), "{log}");
        }
        if i > 1 {
            assert!(
                log.contains("patch-link:") || log.contains("incremental replan:"),
                "{log}"
            );
        }
        let deps = std::fs::read_to_string(dir.join("deps")).unwrap();
        assert!(
            deps.contains("/input.o")
                && deps
                    .lines()
                    .skip(1)
                    .all(|line| !line.contains(root.to_str().unwrap())),
            "{deps}"
        );
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .args(args)
                .args(["-o", "/scratch/out"])
                .env("BALD_CACHE", "0"),
        );
        assert!(
            std::fs::read(root.join("out")).unwrap()
                == std::fs::read(root.join("scratch/out")).unwrap()
        );
    }
    // A formerly missing higher-priority library must invalidate the null proof.
    compile(
        &root,
        "x86_64-linux-gnu",
        "member",
        ".data\n.globl value\nvalue: .quad 19\n",
    );
    checked(Command::new("llvm-ar").current_dir(&root).args([
        "rcs",
        "first/libvalue.a",
        "member.o",
    ]));
    let log = checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", "/out"])
            .env("BALD_CACHE", dir.join("cache")),
    );
    assert!(!log.contains("null-link:"), "{log}");
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", "/scratch/out"])
            .env("BALD_CACHE", "0"),
    );
    assert!(
        std::fs::read(root.join("out")).unwrap()
            == std::fs::read(root.join("scratch/out")).unwrap()
    );
}

#[test]
fn chroot_reuses_native_foreign_formats() {
    for macho in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("scratch")).unwrap();
        let triple = if macho {
            "x86_64-apple-macos11"
        } else {
            "x86_64-pc-windows-msvc"
        };
        let name = if macho { "_entry" } else { "entry" };
        let root_option = format!("--chroot={}", root.display());
        let mut args = vec!["--no-fork", "--stats", "--incremental", &root_option];
        if macho {
            args.extend([
                "-static",
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-no_uuid",
                "-no_adhoc_codesign",
                "-e",
                name,
            ]);
        } else {
            args.extend([
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                "/timestamp:0",
            ]);
        }
        args.push("/input.o");
        for (i, value) in [7, 7, 9].into_iter().enumerate() {
            if i != 1 {
                compile(
                    &root,
                    triple,
                    "input",
                    &format!(".text\n.globl {name}\n{name}: mov ${value},%eax; ret\n"),
                );
            }
            let log = checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .args(&args)
                    .args(["-o", "/out"])
                    .env("BALD_CACHE", dir.join("cache")),
            );
            if i == 1 {
                assert!(log.contains("null-link:"), "{triple}: {log}");
            }
            if i > 1 {
                assert!(
                    log.contains("patch-link:") || log.contains("incremental replan:"),
                    "{triple}: {log}"
                );
            }
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .args(&args)
                    .args(["-o", "/scratch/out"])
                    .env("BALD_CACHE", "0"),
            );
            assert!(
                std::fs::read(root.join("out")).unwrap()
                    == std::fs::read(root.join("scratch/out")).unwrap()
            );
        }
    }
}

#[test]
fn pe_archive_body_growth_retains_selection_and_materializes_current_members() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let triple = "x86_64-pc-windows-msvc";
    compile(
        dir,
        triple,
        "entry",
        ".text\n.globl entry\nentry: call first; call second; ret\n",
    );
    compile(
        dir,
        triple,
        "second",
        ".text\n.globl second\nsecond: mov $19,%eax; ret\n",
    );
    compile(
        dir,
        triple,
        "third",
        ".text\n.globl third\nthird: mov $23,%eax; ret\n",
    );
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
        "lib.a",
    ];
    for (i, size) in [8, 96, 32, 8].into_iter().enumerate() {
        let body = if i == 3 {
            "call third".to_string()
        } else {
            format!("mov ${},%eax", 7 + i)
        };
        compile(
            dir,
            triple,
            "first",
            &format!(".text\n.globl first\nfirst: {body}; ret\n.space {size}\n"),
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "first.o", "second.o", "third.o"]),
        );
        let log = link(dir, &args, false);
        if i == 1 || i == 2 {
            assert!(log.contains("pe-archive-reuse:"), "{log}");
        }
        if i == 3 {
            assert!(!log.contains("pe-archive-reuse:"), "{log}");
        }
        fresh_equal(dir, &args);
    }
}

#[test]
fn macho_unrelated_local_geometry_keeps_call_transformations() {
    for (triple, arch, instruction) in [
        ("x86_64-apple-macos11", "x86_64", "callq _target"),
        ("aarch64-apple-macos11", "arm64", "bl _target"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            triple,
            "target",
            ".text\n.globl _target\n_target: ret\n",
        );
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "-static",
            "-arch",
            arch,
            "-e",
            "_edit",
            "-why_live",
            "_edit",
            "-no_uuid",
            "-no_adhoc_codesign",
            "-platform_version",
            "macos",
            "11",
            "11",
            "target.o",
            "edit.o",
        ];
        for (i, size) in [8, 16, 32].into_iter().enumerate() {
            compile(
                dir,
                triple,
                "edit",
                &format!(
                    ".section __TEXT,__text,regular,pure_instructions\n.globl _edit\n_edit: {instruction}; ret\n.section __DATA,__audit\n.space {size}\n"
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
