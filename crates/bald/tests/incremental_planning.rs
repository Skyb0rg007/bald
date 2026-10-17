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
fn relocated_hits(log: &str) -> usize {
    log.split(" bytes; ")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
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
fn elf_branch_route_changes_keep_unrelated_relocations_and_update_current_calls() {
    for (triple, arm) in [
        ("x86_64-linux-gnu", false),
        ("aarch64-linux-gnu", true),
        ("aarch64_be-linux-gnu", true),
    ] {
        for local_bridge in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            std::fs::create_dir(dir.join("scratch")).unwrap();
            let assemble = |name: &str, source: &str| {
                std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
                checked(
                    Command::new("clang")
                        .current_dir(dir)
                        .args([
                            "-target",
                            triple,
                            "-c",
                            &format!("{name}.s"),
                            "-o",
                            &format!("{name}.o"),
                        ])
                        .output()
                        .unwrap(),
                );
            };
            let (call, jump, returns, exit) = if arm {
                (
                    "bl",
                    "b",
                    "target_a: mov w0,#11\nret\ntarget_b: mov w0,#19\nret",
                    "mov x8,#93\nsvc #0",
                )
            } else {
                (
                    "call",
                    "jmp",
                    "target_a: mov $11,%eax\nret\ntarget_b: mov $19,%eax\nret",
                    "mov %eax,%edi\nmov $60,%eax\nsyscall",
                )
            };
            assemble(
                "targets",
                &format!(
                    ".text\n.globl target_a,target_b\n.hidden target_a,target_b\n{returns}\n.data\n.globl fixed_data\nfixed_data: .quad 7\n"
                ),
            );
            assemble(
                "fixed",
                &format!(
                    ".text\n.globl fixed\nfixed: {call} target_a\nret\n.data\n.quad fixed_data\n"
                ),
            );
            let entry_target = if local_bridge { "bridge" } else { "edit_chain" };
            let bridge = if local_bridge {
                format!(".section .text.bridge,\"ax\"\nbridge: {jump} edit_chain\n")
            } else {
                String::new()
            };
            assemble(
                "entry",
                &format!(".text\n.globl _start\n_start: {call} {entry_target}\n{exit}\n{bridge}"),
            );
            let link = |scratch| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
                command.current_dir(dir).args([
                    "--no-fork",
                    "--stats",
                    "--incremental",
                    "--branch-to-branch",
                    "--no-relax",
                    "--build-id=sha1",
                    "targets.o",
                    "fixed.o",
                    "entry.o",
                    "edit.o",
                    "-o",
                    if scratch { "scratch/out" } else { "out" },
                ]);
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
            for (index, target) in [
                None,
                Some("target_b"),
                Some("target_a"),
                None,
                Some("target_b"),
            ]
            .into_iter()
            .enumerate()
            {
                let body = match target {
                    Some(target) => format!("{jump} {target}"),
                    None if arm => "mov w0,#3\nret".into(),
                    None => "mov $3,%eax\nret".into(),
                };
                assemble(
                    "edit",
                    &format!(
                        ".text\n.globl edit_chain,target_a,target_b\n.hidden edit_chain,target_a,target_b\nedit_chain: {body}\n.space 16-(.-edit_chain),0\n"
                    ),
                );
                let log = link(false);
                if index > 0 {
                    assert!(relocated_hits(&log) >= 2, "{triple}: {log}");
                }
                link(true);
                assert!(
                    std::fs::read(dir.join("out")).unwrap()
                        == std::fs::read(dir.join("scratch/out")).unwrap(),
                    "{triple}: {log}"
                );
                if !arm {
                    let expected = match target {
                        Some("target_a") => 11,
                        Some(_) => 19,
                        None => 3,
                    };
                    assert_eq!(
                        Command::new(dir.join("out")).status().unwrap().code(),
                        Some(expected)
                    );
                }
            }
        }
    }
}
#[test]
fn elf_report_and_lto_vetoes_keep_independently_proved_work() {
    let plugin = Command::new("clang")
        .arg("-print-file-name=LLVMgold.so")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| std::path::PathBuf::from(s.trim()))
        .filter(|p| p.is_file());
    for (partial, lto) in [(false, false), (true, false), (false, true)] {
        if lto && plugin.is_none() {
            eprintln!("skipping: ELF LTO incremental proof check requires clang's LLVMgold.so");
            continue;
        }
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            "x86_64-linux-gnu",
            "fixed",
            "volatile int data=7; int fixed(void){return data;}",
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["crs", "lib.a", "fixed.o"])
                .output()
                .unwrap(),
        );
        let link = |scratch| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command.current_dir(dir).args([
                "--no-fork",
                "--stats",
                "--incremental",
                "--no-relax",
                "--build-id=sha1",
                "-e",
                "edit",
                "edit.o",
                "member.o",
                "lib.a",
                "-o",
                if scratch { "scratch/out" } else { "out" },
            ]);
            if partial {
                command.arg("-r");
            } else {
                command.args(["--gc-sections", "--icf=all"]);
            }
            if lto {
                command.arg("-plugin").arg(plugin.as_ref().unwrap());
            } else {
                command.arg("--print-map");
            }
            command.env(
                "BALD_CACHE",
                if scratch {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            );
            let output = command.output().unwrap();
            let report = output.stdout.clone();
            (checked(output), report)
        };
        for (index, (edit, member)) in [(2, 9), (3, 9), (3, 11), (2, 9)].into_iter().enumerate() {
            compile(
                dir,
                "x86_64-linux-gnu",
                "edit",
                &format!(
                    "int fixed(void); int member(void); int edit(void){{return fixed()+member()+{edit};}}"
                ),
            );
            std::fs::write(
                dir.join("member.c"),
                format!("int member(void){{return {member};}}"),
            )
            .unwrap();
            let mut compiler = Command::new("clang");
            compiler.current_dir(dir).args([
                "--target=x86_64-linux-gnu",
                "-O1",
                "-c",
                "member.c",
                "-o",
                "member.o",
            ]);
            if lto {
                compiler.arg("-flto");
            }
            checked(compiler.output().unwrap());
            let (log, report) = link(false);
            if index > 0 {
                assert!(
                    relocated_hits(&log) > 0,
                    "partial={partial}, lto={lto}: {log}"
                );
                assert!(log.contains("incremental resolution: reused "), "{log}");
                if !partial {
                    assert!(log.contains("incremental layout: reused 1 groups"), "{log}");
                }
            }
            let (_, fresh_report) = link(true);
            if !lto {
                assert!(!report.is_empty());
                assert_eq!(report, fresh_report);
            }
            assert!(
                std::fs::read(dir.join("out")).unwrap()
                    == std::fs::read(dir.join("scratch/out")).unwrap(),
                "partial={partial}, lto={lto}: {log}"
            );
        }
    }
}

#[test]
fn elf_merge_proofs_follow_referenced_fragments_instead_of_whole_maps() {
    for triple in [
        "x86_64-linux-gnu",
        "aarch64-linux-gnu",
        "aarch64_be-linux-gnu",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        let asm = |name: &str, text: &str| {
            std::fs::write(dir.join(format!("{name}.s")), text).unwrap();
            checked(
                Command::new("clang")
                    .current_dir(dir)
                    .args([
                        "-target",
                        triple,
                        "-c",
                        &format!("{name}.s"),
                        "-o",
                        &format!("{name}.o"),
                    ])
                    .output()
                    .unwrap(),
            );
        };
        asm(
            "fixed",
            ".section .rodata.str1.1,\"aMS\",@progbits,1\n.Lkeep: .asciz \"KEEP\"\n.asciz \"tail\"\n.data\n.quad .Lkeep\n.text\n.globl _start\n_start: ret\n",
        );
        std::fs::write(dir.join("script"), "SECTIONS { .text 0x400000 : { *(.text) } .rodata 0x410000 : { *(.rodata*) } .data 0x420000 : { *(.data) } }").unwrap();
        let link = |scratch| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
            c.current_dir(dir).args([
                "--no-fork",
                "--stats",
                "--incremental",
                "--no-relax",
                "-T",
                "script",
                "fixed.o",
                "edit.o",
                "-o",
                if scratch { "scratch/out" } else { "out" },
            ]);
            c.env(
                "BALD_CACHE",
                if scratch {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            );
            checked(c.output().unwrap())
        };
        let mut old_pointer = None;
        for (index, text) in ["Xtail", "XFAIL", "XXKEEP", "Xtail"]
            .into_iter()
            .enumerate()
        {
            asm(
                "edit",
                &format!(".section .rodata.str1.1,\"aMS\",@progbits,1\n.asciz \"{text}\"\n"),
            );
            let log = link(false);
            if index == 1 {
                assert_eq!(relocated_hits(&log), 1, "{triple}: {log}");
            }
            link(true);
            assert!(
                std::fs::read(dir.join("out")).unwrap()
                    == std::fs::read(dir.join("scratch/out")).unwrap(),
                "{triple}: {log}"
            );
            checked(
                Command::new("llvm-objcopy")
                    .current_dir(dir)
                    .args(["--dump-section", ".data=pointer", "out"])
                    .output()
                    .unwrap(),
            );
            let pointer = std::fs::read(dir.join("pointer")).unwrap();
            if index == 1 {
                assert_eq!(old_pointer.as_ref(), Some(&pointer));
            }
            if index == 2 {
                assert_ne!(old_pointer.as_ref(), Some(&pointer));
            }
            old_pointer = Some(pointer);
        }
    }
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
            if index == 1 {
                assert!(
                    !log.contains("incremental resolution: reused 16 groups, rebuilt 0 groups"),
                    "{log}"
                );
            }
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

#[test]
fn archive_gc_icf_and_script_plans_survive_body_edits_and_reject_graph_edits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "fixed",
        "__attribute__((section(\".text.one\"))) int one(void){return 7;} __attribute__((section(\".text.two\"))) int two(void){return 7;}",
    );
    compile(
        dir,
        "x86_64-linux-gnu",
        "member",
        "int member(void){return 9;}",
    );
    checked(
        Command::new("ar")
            .current_dir(dir)
            .args(["crs", "lib.a", "member.o"])
            .output()
            .unwrap(),
    );
    std::fs::write(dir.join("script"), "SECTIONS { . = 0x400000; .text : { KEEP(*(.text.one)) KEEP(*(.text.two)) *(.text*) } . = ALIGN(0x1000); anchor = ADDR(.text) + SIZEOF(.text); .data : { *(.data*) } .bss : { *(.bss*) } /DISCARD/ : { *(.eh_frame*) } }").unwrap();
    let run = |scratch: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command.current_dir(dir).args([
            "--no-fork",
            "--stats",
            "--incremental",
            "--gc-sections",
            "--icf=all",
            "--build-id=none",
            "-e",
            "edit",
            "-T",
            "script",
            "fixed.o",
            "edit.o",
            "lib.a",
            "-o",
            if scratch { "scratch" } else { "out" },
        ]);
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
    for (index, source) in [
        "extern int member(void); int edit(void){return member()+2;}",
        "extern int member(void); int edit(void){return member()+3;}",
        "int edit(void){return 3;}",
        "extern int member(void); int edit(void){return member()+2;}",
    ]
    .iter()
    .enumerate()
    {
        compile(dir, "x86_64-linux-gnu", "edit", source);
        let log = run(false);
        if index == 1 {
            assert!(
                log.contains("incremental archive-closure: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
            assert!(
                log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
            assert!(log.contains("incremental icf-candidates: reused"), "{log}");
            assert!(
                log.contains("incremental script-expressions: reused"),
                "{log}"
            );
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn wasm_archive_gc_and_metadata_reuse_while_compressed_code_changes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(dir, "wasm32", "fixed", "int fixed(void){return 7;}");
    compile(dir, "wasm32", "member", "int member(void){return 9;}");
    checked(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["crs", "lib.a", "member.o"])
            .output()
            .unwrap(),
    );
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let link = |scratch| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command.current_dir(dir).args([
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--export=edit",
            "--compress-relocations",
            "--strip-debug",
            "fixed.o",
            "edit.o",
            "lib.a",
            "-o",
            if scratch {
                "scratch/out.wasm"
            } else {
                "out.wasm"
            },
        ]);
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
    for (index, value) in [2, 3, 4, 2].into_iter().enumerate() {
        compile(
            dir,
            "wasm32",
            "edit",
            &format!(
                "int fixed(void); int member(void); int edit(void){{return fixed()+member()+{value};}}"
            ),
        );
        let log = link(false);
        if index > 0 {
            assert!(
                log.contains("incremental archive-closure: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
            assert!(
                log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
            assert!(
                log.contains("incremental name-metadata: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
        }
        link(true);
        assert_eq!(
            std::fs::read(dir.join("out.wasm")).unwrap(),
            std::fs::read(dir.join("scratch/out.wasm")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn wasm_reports_and_replaced_outputs_retain_independent_transforms() {
    for partial in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            "wasm32",
            "fixed",
            "volatile int fixed_value=7; int fixed(void){return fixed_value;}",
        );
        let link = |scratch| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command.current_dir(dir).args([
                "--wasm",
                "--stats",
                "--incremental",
                "--print-map",
                "fixed.o",
                "edit.o",
                "-o",
                if scratch {
                    "scratch/out.wasm"
                } else {
                    "out.wasm"
                },
            ]);
            if partial {
                command.arg("-r");
            } else {
                command.args(["--no-entry", "--export=edit"]);
            }
            command.env(
                "BALD_CACHE",
                if scratch {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            );
            let output = command.output().unwrap();
            let report = String::from_utf8(output.stdout.clone()).unwrap();
            let log = checked(output);
            assert!(report.contains("fixed_value"), "{report}\n{log}");
            assert!(report.contains("edit"), "{report}\n{log}");
            (log, report)
        };
        for (index, value) in [2, 3, 4, 2].into_iter().enumerate() {
            compile(
                dir,
                "wasm32",
                "edit",
                &format!("int fixed(void); int edit(void){{return fixed()+{value};}}"),
            );
            if index == 2 {
                std::fs::write(dir.join("out.wasm"), b"externally replaced image").unwrap();
            } else if index == 3 {
                std::fs::remove_file(dir.join("out.wasm")).unwrap();
            }
            let (log, report) = link(false);
            if index > 0 {
                assert!(relocated_hits(&log) > 0, "partial={partial}: {log}");
                assert!(
                    log.contains("incremental name-metadata: reused 1 groups"),
                    "{log}"
                );
            }
            let (_, fresh_report) = link(true);
            assert_eq!(report, fresh_report, "partial={partial}");
            assert!(
                std::fs::read(dir.join("out.wasm")).unwrap()
                    == std::fs::read(dir.join("scratch/out.wasm")).unwrap(),
                "partial={partial}: {log}"
            );
        }
    }
}

#[test]
fn pe_and_macho_gc_and_folding_plans_match_fresh_links_after_body_edits() {
    for (triple, macho) in [
        ("x86_64-pc-windows-msvc", false),
        ("arm64-apple-macos11", true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let cc = |file: &str, source: &str| {
            std::fs::write(dir.join(format!("{file}.c")), source).unwrap();
            checked(
                Command::new("clang")
                    .current_dir(dir)
                    .args([
                        "-target",
                        triple,
                        "-O1",
                        "-ffunction-sections",
                        "-fno-stack-protector",
                        "-c",
                    ])
                    .arg(format!("{file}.c"))
                    .arg("-o")
                    .arg(format!("{file}.o"))
                    .output()
                    .unwrap(),
            );
        };
        cc(
            "fixed",
            "int fixed(void){return 7;} int twin(void){return 7;}",
        );
        cc("member", "int member(void){return 9;}");
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["crs", "lib.a", "member.o"])
                .output()
                .unwrap(),
        );
        std::fs::create_dir(dir.join("scratch")).unwrap();
        let link = |scratch| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command.current_dir(dir).args(["--no-fork", "--stats"]);
            if macho {
                command.args([
                    "--incremental",
                    "--icf=all",
                    "-dead_strip",
                    "-static",
                    "-arch",
                    "arm64",
                    "-e",
                    "_edit",
                    "-u",
                    "_twin",
                    "-no_uuid",
                    "-no_adhoc_codesign",
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-o",
                    if scratch { "scratch/out" } else { "out" },
                ]);
            } else {
                command.args([
                    "/incremental",
                    "/entry:edit",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/opt:ref,icf",
                    "/include:twin",
                    if scratch {
                        "/out:scratch/out"
                    } else {
                        "/out:out"
                    },
                ]);
            }
            command.args(["fixed.o", "edit.o", "lib.a"]);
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
        for (index, value) in [2, 3, 4, 2].into_iter().enumerate() {
            cc(
                "edit",
                &format!(
                    "int fixed(void); int member(void); int edit(void){{return fixed()+member()+{value};}}"
                ),
            );
            let log = link(false);
            if index > 0 {
                if macho {
                    assert!(
                        log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                        "{triple}: {log}"
                    );
                } else {
                    assert!(log.contains("pe-archive-reuse"), "{triple}: {log}");
                }
            }
            link(true);
            assert_eq!(
                std::fs::read(dir.join("out")).unwrap(),
                std::fs::read(dir.join("scratch/out")).unwrap(),
                "{triple}: {log}"
            );
        }
    }
}

#[test]
fn wasm_bitcode_archive_order_reuses_current_generated_symbols() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "fixed",
        "volatile int fixed_value=7; int fixed(void){return fixed_value;}",
    );
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let link = |scratch| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command.current_dir(dir).args([
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--export=edit",
            "fixed.o",
            "edit.o",
            "lib.a",
            "-o",
            if scratch {
                "scratch/out.wasm"
            } else {
                "out.wasm"
            },
        ]);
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
    for (index, (edit, member)) in [(2, 9), (3, 9), (3, 11), (2, 9)].into_iter().enumerate() {
        compile(
            dir,
            "wasm32",
            "edit",
            &format!(
                "int fixed(void); int member(void); int edit(void){{return fixed()+member()+{edit};}}"
            ),
        );
        std::fs::write(
            dir.join("member.c"),
            format!("int member(void){{return {member};}}"),
        )
        .unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args([
                    "--target=wasm32",
                    "-flto",
                    "-O1",
                    "-c",
                    "member.c",
                    "-o",
                    "member.o",
                ])
                .output()
                .unwrap(),
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["crs", "lib.a", "member.o"])
                .output()
                .unwrap(),
        );
        let log = link(false);
        if index > 0 {
            assert!(log.contains("incremental gc: reused 1 groups"), "{log}");
            assert!(
                log.contains("incremental name-metadata: reused 1 groups"),
                "{log}"
            );
            assert!(relocated_hits(&log) > 0, "{log}");
            let reused = log
                .split("incremental archive-order: reused ")
                .nth(1)
                .and_then(|tail| tail.split_whitespace().next())
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0);
            assert!(
                reused > 0 || log.contains("incremental archive-closure: reused 1 groups"),
                "{log}"
            );
            if index == 1 {
                assert!(
                    log.contains("incremental archive-closure: reused 1 groups"),
                    "{log}"
                );
                assert!(log.contains("wasm-lto-replay"), "{log}");
                assert!(log.contains("incremental replan:"), "{log}");
            }
        }
        link(true);
        assert_eq!(
            std::fs::read(dir.join("out.wasm")).unwrap(),
            std::fs::read(dir.join("scratch/out.wasm")).unwrap(),
            "{log}"
        );
        let result = Command::new("node").args(["-e", "WebAssembly.instantiate(require('fs').readFileSync(process.argv[1]),{}).then(({instance})=>{console.log(instance.exports.edit())})"]).arg(dir.join("out.wasm")).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            (7 + edit + member).to_string()
        );
    }
}

#[test]
fn just_symbols_gc_reuses_body_edits_and_observes_external_value_changes() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let run = |scratch| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
        cmd.current_dir(dir).args([
            "--no-fork",
            "--incremental",
            "--stats",
            "--gc-sections",
            "--build-id=none",
            "-e",
            "edit",
            "--just-symbols=defs.o",
            "edit.o",
            "-o",
            if scratch { "scratch" } else { "out" },
        ]);
        cmd.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(cmd.output().unwrap())
    };
    for (i, (body, value)) in [(2, 0x1234), (3, 0x1234), (3, 0x4321), (2, 0x1234)]
        .into_iter()
        .enumerate()
    {
        compile(
            dir,
            "x86_64-linux-gnu",
            "edit",
            &format!("extern char anchor; long edit(void){{return (long)&anchor+{body};}}"),
        );
        std::fs::write(
            dir.join("defs.s"),
            format!(".globl anchor\n.set anchor,{value}\n"),
        )
        .unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args(["--target=x86_64-linux-gnu", "-c", "defs.s", "-o", "defs.o"])
                .output()
                .unwrap(),
        );
        let log = run(false);
        if i == 1 {
            assert!(log.contains("incremental gc: reused 1 groups"), "{log}");
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn graph_edits_keep_independent_gc_nodes_and_icf_components() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let asm = |name: &str, source: &str| {
        std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args([
                    "--target=x86_64-linux-gnu",
                    "-c",
                    &format!("{name}.s"),
                    "-o",
                    &format!("{name}.o"),
                ])
                .output()
                .unwrap(),
        );
    };
    asm(
        "fixed",
        ".section .text.x,\"ax\"\n.globl x\nx: mov $42,%eax; ret\n.section .text.y,\"ax\"\n.globl y\ny: mov $42,%eax; ret\n",
    );
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "--no-fork",
            "--stats",
            "--incremental",
            "--gc-sections",
            "--icf=all",
            "--build-id=none",
            "-e",
            "edit",
            "-u",
            "y",
            "-u",
            "b",
            "fixed.o",
            "edit.o",
            "-o",
            if scratch { "scratch" } else { "out" },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for (i, value) in [7, 9, 7].into_iter().enumerate() {
        asm(
            "edit",
            &format!(
                ".section .text.a,\"ax\"\n.globl a\na: mov ${value},%eax; ret\n.section .text.b,\"ax\"\n.globl b\nb: mov $7,%eax; ret\n.section .text.edit,\"ax\"\n.globl edit\nedit: call {}; call x; ret\n",
                if value == 7 { "a" } else { "b" }
            ),
        );
        let log = run(false);
        if i > 0 {
            for phase in if i == 1 {
                vec!["elf-gc-nodes", "elf-icf-components"]
            } else {
                vec!["gc", "elf-icf-components"]
            } {
                let n = log
                    .split(&format!("incremental {phase}: reused "))
                    .nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                assert!(n > 0, "{phase}: {log}");
            }
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn wasm_pic_graph_edits_preserve_current_discovery_order() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "fixed",
        "int one=7,two=11; int fixed(void){return one;}",
    );
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "--wasm",
            "--stats",
            "--incremental",
            "--experimental-pic",
            "--shared",
            "--no-entry",
            "--export=edit",
            "--compress-relocations",
            "--strip-debug",
            "fixed.o",
            "edit.o",
            "-o",
            if scratch {
                "scratch/out.wasm"
            } else {
                "out.wasm"
            },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for (i, target) in ["one", "two", "one"].into_iter().enumerate() {
        compile(
            dir,
            "wasm32",
            "edit",
            &format!(
                "extern int {target}; int fixed(void); int edit(void){{return fixed()+{target};}}"
            ),
        );
        let log = run(false);
        if i == 1 {
            let hits = log
                .split("incremental wasm-gc-nodes: reused ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            assert!(hits > 0, "{log}");
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out.wasm")).unwrap(),
            std::fs::read(dir.join("scratch/out.wasm")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn elf_v1_descriptor_changes_and_unrelated_bodies_match_fresh_links() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile(
        dir,
        "powerpc64-linux-gnu",
        "edit",
        "int target(void); int edit(void){return target()+2;}",
    );
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "--no-fork",
            "--incremental",
            "--stats",
            "--no-relax",
            "--icf=all",
            "--build-id=none",
            "-e",
            "edit",
            "fixed.o",
            "edit.o",
            "-o",
            if scratch { "scratch" } else { "out" },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for target in [".one", ".two", ".one"] {
        std::fs::write(dir.join("fixed.s"),format!(".section .opd,\"aw\",@progbits\n.p2align 3\n.globl target\n.type target,@function\ntarget: .quad {target},.TOC.@tocbase,0\n.section .text.one,\"ax\",@progbits\n.one: li 3,7; blr\n.section .text.two,\"ax\",@progbits\n.two: li 3,11; blr\n")).unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args([
                    "--target=powerpc64-linux-gnu",
                    "-c",
                    "fixed.s",
                    "-o",
                    "fixed.o",
                ])
                .output()
                .unwrap(),
        );
        let log = run(false);
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn large_wasm_graph_edits_reuse_dense_membership() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let source: String = (0..17000)
        .map(|i| format!("int g{i}={};\n", i + 1))
        .collect();
    compile(dir, "wasm32", "fixed", &source);
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--export=edit",
            "--compress-relocations",
            "--strip-debug",
            "fixed.o",
            "edit.o",
            "-o",
            if scratch {
                "scratch/out.wasm"
            } else {
                "out.wasm"
            },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for (i, n) in [0, 1, 0].into_iter().enumerate() {
        compile(
            dir,
            "wasm32",
            "edit",
            &format!("extern int g{n}; int edit(void){{return g{n};}}"),
        );
        let log = run(false);
        if i == 1 {
            assert!(log.contains("incremental wasm-gc-nodes: reused "), "{log}");
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out.wasm")).unwrap(),
            std::fs::read(dir.join("scratch/out.wasm")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn nonallocated_comdat_twins_reuse_across_unrelated_symbol_edits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    for (name, n, reference) in [("first", 111, false), ("second", 222, true)] {
        let source = format!(
            ".section .text.sig,\"axG\",@progbits,sig,comdat\n.globl sig\nsig: ret\n.section .debug_pair,\"G\",@progbits,sig,comdat\n.Lpayload: .quad {n}\n{}",
            if reference {
                ".section .debug_refs,\"\",@progbits\n.quad .Lpayload\n"
            } else {
                ""
            }
        );
        std::fs::write(dir.join(format!("{name}.s")), source).unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args([
                    "--target=x86_64-linux-gnu",
                    "-c",
                    &format!("{name}.s"),
                    "-o",
                    &format!("{name}.o"),
                ])
                .output()
                .unwrap(),
        );
    }
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "--no-fork",
            "--stats",
            "--incremental",
            "--icf=all",
            "--build-id=none",
            "-e",
            "edit",
            "first.o",
            "second.o",
            "edit.o",
            "-o",
            if scratch { "scratch" } else { "out" },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for (i, n) in [7, 9, 7].into_iter().enumerate() {
        compile(
            dir,
            "x86_64-linux-gnu",
            "edit",
            &format!("int unrelated{n}; int edit(void){{return {n};}}"),
        );
        let log = run(false);
        if i > 0 {
            let hits = log
                .split("incremental elf-debug-relocations: reused ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            assert!(hits > 0, "{log}");
        }
        run(true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch")).unwrap(),
            "{log}"
        );
    }
}

#[test]
fn macho_live_support_rebuilds_current_why_live_parents() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    let run = |scratch| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.current_dir(dir).args([
            "-arch",
            "arm64",
            "-static",
            "-e",
            "_main",
            "-dead_strip",
            "-why_live",
            "_support",
            "--stats",
            "main.o",
            "-o",
            if scratch { "scratch/out" } else { "out" },
        ]);
        c.env(
            "BALD_CACHE",
            if scratch {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
        checked(c.output().unwrap())
    };
    for value in [7, 9, 7] {
        std::fs::write(dir.join("main.s"),format!(".text\n.globl _main\n_main: mov w0,#{value}; ret\n.section __DATA,__ls,regular,live_support\n.globl _support\n_support: .quad _main\n.subsections_via_symbols\n")).unwrap();
        checked(
            Command::new("clang")
                .current_dir(dir)
                .args([
                    "--target=arm64-apple-macos11",
                    "-c",
                    "main.s",
                    "-o",
                    "main.o",
                ])
                .output()
                .unwrap(),
        );
        let cached = run(false);
        let fresh = run(true);
        let report = |s: &str| {
            s.lines()
                .filter(|s| s.contains(" from "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert!(!report(&cached).is_empty(), "{cached}");
        assert_eq!(report(&cached), report(&fresh));
        assert!(
            std::fs::read(dir.join("out")).unwrap()
                == std::fs::read(dir.join("scratch/out")).unwrap(),
            "cached image differs from fresh image"
        );
    }
}
