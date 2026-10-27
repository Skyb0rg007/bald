//! Independent edits must retain transformations that cannot observe them.
use bald_test_support_incremental::compile_asm as compile;
use std::path::Path;
use std::process::Command;
fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = String::from_utf8(output.stderr).unwrap();
    if log.contains("incremental replan:") {
        assert!(
            !log.contains("fell back to full link"),
            "intermediate refusal misreported the final strategy: {log}"
        );
    }
    log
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
fn chroot_rename_checks_the_actual_input_kind() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let root = dir.join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "start",
        ".text\n.globl _start\n_start: ret\n",
    );
    let old = dir.join("old.so");
    let new = dir.join("new.so");
    let rooted = |path: &Path| root.join(path.strip_prefix("/").unwrap());
    std::fs::create_dir_all(rooted(&old).parent().unwrap()).unwrap();
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(["--no-fork", "-shared", "start.o", "-o"])
            .arg(rooted(&old))
            .env("BALD_CACHE", "0"),
    );
    std::fs::copy(rooted(&old), rooted(&new)).unwrap();
    // A host object must not certify the rooted DSO as name-independent.
    std::fs::copy(dir.join("start.o"), &new).unwrap();
    let root_option = format!("--chroot={}", root.display());
    for library in [&old, &new, &old] {
        let args = [
            "--no-fork",
            "--stats",
            &root_option,
            "--no-as-needed",
            "start.o",
            library.to_str().unwrap(),
        ];
        link(dir, &args, false);
        link(dir, &args, true);
        assert!(
            std::fs::read(dir.join("out")).unwrap()
                == std::fs::read(dir.join("scratch/out")).unwrap(),
            "a renamed DSO must update DT_NEEDED through the current root"
        );
    }
    // A genuine rooted object rename remains eligible for a null link even
    // when neither logical path exists on the host. Keep the basename so
    // the synthesized FILE symbol does not itself require an output edit.
    let old = dir.join("old/start.o");
    let new = dir.join("new/start.o");
    for object in [&old, &new] {
        std::fs::create_dir_all(rooted(object).parent().unwrap()).unwrap();
        std::fs::copy(dir.join("start.o"), rooted(object)).unwrap();
    }
    for (step, object) in [&old, &new].into_iter().enumerate() {
        let args = [
            "--no-fork",
            "--stats",
            &root_option,
            object.to_str().unwrap(),
        ];
        let log = link(dir, &args, false);
        if step == 1 {
            assert!(log.contains("null-link:"), "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
/// PE applies relocation fields directly; neighbouring edits must still
/// match a fresh link.
fn pe_neighbor_edits_rewrite_only_the_actual_field() {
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
        for value in [7, 9, 11] {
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
            assert_eq!(relocated(&log), 0, "{triple}: {log}");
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
/// PE extraction runs afresh on every full link (proving a retained
/// selection parsed every archive member); body growth must still
/// materialize the current members.
fn pe_archive_body_growth_reselects_and_materializes_current_members() {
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
        assert!(!log.contains("pe-archive-reuse:"), "{log}");
        fresh_equal(dir, &args);
    }
}

#[test]
/// Mach-O applies relocations directly; unrelated local geometry must
/// still leave calls matching a fresh link.
fn macho_unrelated_local_geometry_keeps_calls_current() {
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
        for size in [8, 16, 32] {
            compile(
                dir,
                triple,
                "edit",
                &format!(
                    ".section __TEXT,__text,regular,pure_instructions\n.globl _edit\n_edit: {instruction}; ret\n.section __DATA,__audit\n.space {size}\n"
                ),
            );
            let log = link(dir, &args, false);
            assert_eq!(relocated(&log), 0, "{triple}: {log}");
            fresh_equal(dir, &args);
        }
    }
}

fn plan_hits(log: &str, phase: &str) -> usize {
    log.lines()
        .filter_map(|line| line.split(&format!("incremental {phase}: reused ")).nth(1))
        .filter_map(|line| line.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
#[test]
fn elf_candidate_proofs_ignore_unused_symbol_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "fixed",
        ".section .text.one,\"ax\"\n.globl one\none: mov $7,%eax; ret\n.section .text.two,\"ax\"\n.globl two\ntwo: mov $7,%eax; ret\n",
    );
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "--icf=all",
        "-t",
        "-e",
        "edit",
        "fixed.o",
        "edit.o",
    ];
    for (i, name) in ["", "unused_one", "unused_two"].into_iter().enumerate() {
        let metadata = if name.is_empty() {
            String::new()
        } else {
            format!(".local {name}\n.set {name},17\n")
        };
        compile(
            dir,
            "x86_64-linux-gnu",
            "edit",
            &format!(".text\n.globl edit\nedit: mov $9,%eax; ret\n{metadata}"),
        );
        let log = link(dir, &args, false);
        if i > 0 {
            assert!(plan_hits(&log, "icf-candidates") >= 3, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn native_candidate_analyses_survive_an_independent_body_edit() {
    for macho in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        let triple = if macho {
            "aarch64-apple-macos11"
        } else {
            "x86_64-pc-windows-msvc"
        };
        for (i, value) in [7, 9, 11].into_iter().enumerate() {
            for (name, source) in [
                (
                    "fixed",
                    "int one(int x){return x+7;} int two(int x){return x+7;}".to_string(),
                ),
                (
                    "edit",
                    format!("int one(int); int edit(int x){{return one(x)+{value};}}"),
                ),
            ] {
                if i > 0 && name == "fixed" {
                    continue;
                }
                std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
                checked(Command::new("clang").current_dir(dir).args([
                    "-target",
                    triple,
                    "-O1",
                    "-fvisibility=hidden",
                    "-ffunction-sections",
                    "-c",
                    &format!("{name}.c"),
                    "-o",
                    &format!("{name}.o"),
                ]));
            }
            let args = if macho {
                vec![
                    "--no-fork",
                    "--stats",
                    "--incremental",
                    "--icf=all",
                    "-static",
                    "-arch",
                    "arm64",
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
                    "fixed.o",
                    "edit.o",
                ]
            } else {
                vec![
                    "--no-fork",
                    "--stats",
                    "/incremental",
                    "/release",
                    "/opt:icf",
                    "/timestamp:0",
                    "/entry:edit",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "fixed.o",
                    "edit.o",
                ]
            };
            let log = link(dir, &args, false);
            if i > 0 {
                assert!(plan_hits(&log, "icf-candidates") >= 2, "{triple}: {log}");
            }
            fresh_equal(dir, &args);
        }
    }
}

#[test]
fn elf_plain_data_transform_does_not_observe_an_unrelated_got() {
    // Relative data keeps a substantive reuse proof after absolute words go direct.
    for (triple, got_instruction, initial) in [
        (
            "x86_64-linux-gnu",
            "mov target@GOTPCREL(%rip),%rax",
            "mov $9,%rax",
        ),
        (
            "aarch64-linux-gnu",
            "adrp x0,:got:target; ldr x0,[x0,:got_lo12:target]",
            "mov x0,#9",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            triple,
            "fixed",
            ".data\n.globl target,pointer\ntarget: .quad 123\npointer: .quad target\n.section .data.proof,\"aw\"\n.quad target-.\n",
        );
        std::fs::write(dir.join("script"),"SECTIONS { .text 0x400000 : { *(.text*) } .data 0x410000 : { *(.data*) } .got 0x420000 : { *(.got*) } /DISCARD/ : { *(.eh_frame*) } }").unwrap();
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "--no-relax",
            "--build-id=none",
            "-e",
            "edit",
            "-T",
            "script",
            "fixed.o",
            "edit.o",
        ];
        for (i, instruction) in [initial, got_instruction, initial].into_iter().enumerate() {
            compile(
                dir,
                triple,
                "edit",
                &format!(".text\n.globl edit\nedit: {instruction}; ret\n"),
            );
            let log = link(dir, &args, false);
            // x86-64 applies its relocations directly rather than proving them.
            if i == 1 && !triple.starts_with("x86_64") {
                assert!(relocated(&log) > 0, "{triple}: {log}");
            }
            fresh_equal(dir, &args);
        }
    }
}

#[test]
fn elf_unrelated_ifunc_does_not_switch_the_plain_relocation_proof() {
    // x86-64 applies the independent relative field directly; it must still
    // match a fresh link across the new IFUNC.
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "fixed",
        ".data\n.globl target,pointer\ntarget: .quad 123\npointer: .quad target\n.section .data.proof,\"aw\"\n.quad target-.\n",
    );
    std::fs::write(dir.join("script"),"SECTIONS { .text 0x400000 : { *(.text*) *(.iplt*) } .data 0x410000 : { *(.data*) } .got 0x420000 : { *(.got*) *(.igot*) } /DISCARD/ : { *(.eh_frame*) } }").unwrap();
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "--no-relax",
        "--build-id=none",
        "-e",
        "edit",
        "-T",
        "script",
        "fixed.o",
        "edit.o",
    ];
    for (i,body) in ["mov $9,%rax; ret", "call indirect; ret\n.globl indirect\n.type indirect,@gnu_indirect_function\n.set indirect,resolver\nresolver: lea actual(%rip),%rax; ret\nactual: mov $9,%rax; ret"].into_iter().enumerate() {
        compile(dir,"x86_64-linux-gnu","edit",&format!(".text\n.globl edit\nedit: {body}\n"));
        let log=link(dir,&args,false);
        if i>0 {assert_eq!(relocated(&log),0,"{log}");}
        fresh_equal(dir,&args);
    }
}

#[test]
fn elfv1_normalization_preserves_original_file_identity() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "--no-relax",
        "-e",
        "edit",
        "input.o",
    ];
    for (i, value) in [7, 7, 9, 9].into_iter().enumerate() {
        if i == 0 || i == 2 {
            std::fs::write(
                dir.join("input.c"),
                format!("int edit(void){{return {value};}}"),
            )
            .unwrap();
            checked(Command::new("clang").current_dir(dir).args([
                "-target",
                "powerpc64-linux-gnu",
                "-O1",
                "-c",
                "input.c",
                "-o",
                "input.o",
            ]));
        }
        let log = link(dir, &args, false);
        if i == 1 || i == 3 {
            assert!(
                log.contains("null-link:"),
                "ELFv1 normalization changed the cached source identity: {log}"
            );
        }
        if i == 2 {
            assert!(
                log.contains("incremental replan:") || log.contains("patch-link:"),
                "{log}"
            );
        }
        fresh_equal(dir, &args);
    }
}

#[test]
fn pe_archive_proof_does_not_dereference_an_unused_invalid_weak_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        "x86_64-pc-windows-msvc",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    std::fs::write(
        dir.join("unused.c"),
        "__attribute__((weak)) int unused(void){return 7;}",
    )
    .unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        "x86_64-pc-windows-msvc",
        "-c",
        "unused.c",
        "-o",
        "unused.o",
    ]));
    let mut bytes = std::fs::read(dir.join("unused.o")).unwrap();
    let table = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let mut i = 0;
    let mut changed = false;
    while i < count {
        let at = table + i * 18;
        let aux = bytes[at + 17] as usize;
        if bytes[at + 16] == 105 && aux > 0 {
            bytes[at + 18..at + 22].copy_from_slice(&u32::MAX.to_le_bytes());
            changed = true;
            break;
        }
        i += 1 + aux;
    }
    assert!(changed, "fixture has no weak auxiliary record");
    std::fs::write(dir.join("unused.o"), bytes).unwrap();
    checked(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["rcs", "lib.a", "unused.o"]),
    );
    let args = [
        "--no-fork",
        "--stats",
        "/incremental",
        "/release",
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        "entry.o",
        "lib.a",
    ];
    link(dir, &args, false);
    fresh_equal(dir, &args);
}
