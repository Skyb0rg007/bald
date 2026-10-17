//! Reuse must follow the dependencies of a phase or relocation form.
use std::path::Path;
use std::process::Command;

fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, triple: &str, name: &str, source: &str, c: bool) {
    let input = format!("{name}.{}", if c { "c" } else { "s" });
    std::fs::write(dir.join(&input), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-O1",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        &input,
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, args: &[&str], fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", if fresh { "scratch/out" } else { "out" }])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}
fn hits(log: &str, phase: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(&format!("incremental {phase}: reused ")).nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
fn relocated(log: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(" bytes; ").nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    temp
}
#[test]
fn wasm_archive_selection_uses_metadata_and_current_native_bodies() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int member(int); int fixed(int x){return member(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "helper",
        "int helper(int x){return x+17;}",
        true,
    );
    let args = [
        "--wasm",
        "--stats",
        "--incremental",
        "--no-entry",
        "--print-gc-sections",
        "--export=fixed",
        "entry.o",
        "lib.a",
    ];
    for i in 0..5 {
        let source = match i {
            0 | 1 => "int member(int x){return x+7;}",
            2 | 3 => "int member(int x){return x*x+8;}",
            _ => "int helper(int); int member(int x){return helper(x);}",
        };
        compile(dir, "wasm32", "member", source, true);
        compile(
            dir,
            "wasm32",
            "unused",
            &format!(
                "int unused(int x){{return x+{};}}",
                if i < 3 { 9 } else { 10 }
            ),
            true,
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "member.o", "unused.o", "helper.o"]),
        );
        let log = link(dir, &args, false);
        if (1..4).contains(&i) {
            assert!(hits(&log, "archive-closure") > 0, "{i}: {log}");
        }
        if i == 4 {
            assert_eq!(hits(&log, "archive-closure"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn elf_archive_selection_ignores_irrelevant_eager_geometry_and_symbol_sizes() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "helper",
        ".text\n.globl helper\nhelper: ret\n",
        false,
    );
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "-t",
        "-e",
        "entry",
        "entry.o",
        "lib.a",
    ];
    for i in 0..5 {
        let target = if i == 4 { "helper" } else { "member" };
        compile(
            dir,
            "x86_64-linux-gnu",
            "entry",
            &format!(
                ".text\n.globl entry\nentry: call {target}; ret\n.data\n.local unused\nunused: .space {}\n",
                8 + i * 16
            ),
            false,
        );
        compile(
            dir,
            "x86_64-linux-gnu",
            "member",
            &format!(
                ".text\n.globl member\n.type member,@function\nmember: ret\n.size member,{}\n",
                i + 1
            ),
            false,
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "member.o", "helper.o"]),
        );
        let log = link(dir, &args, false);
        if (1..4).contains(&i) {
            assert!(hits(&log, "archive-closure") > 0, "{i}: {log}");
        }
        if i == 4 {
            assert_eq!(hits(&log, "archive-closure"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn macho_definition_selection_ignores_local_symbol_edits() {
    let temp = fixture();
    let dir = temp.path();
    let args = [
        "--no-fork",
        "--stats",
        "--incremental",
        "-static",
        "-arch",
        "x86_64",
        "-e",
        "_entry",
        "-why_live",
        "_entry",
        "-no_uuid",
        "-no_adhoc_codesign",
        "-platform_version",
        "macos",
        "11",
        "11",
        "entry.o",
    ];
    for (i, extra) in [
        "",
        ".set unused_a,17\n",
        ".set unused_longer_name,19\n",
        ".globl _new\n.set _new,17\n",
    ]
    .iter()
    .enumerate()
    {
        compile(
            dir,
            "x86_64-apple-macos11",
            "entry",
            &format!(".text\n.globl _entry\n_entry: ret\n{extra}"),
            false,
        );
        let log = link(dir, &args, false);
        if i == 1 || i == 2 {
            assert!(hits(&log, "definitions") > 0, "{log}");
        }
        if i == 3 {
            assert_eq!(hits(&log, "definitions"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn wasm_direct_calls_ignore_tls_base_but_tls_addresses_stay_current() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "target",
        "int target(int x){return x+11;}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "fixed",
        "int target(int); int fixed(int x){return target(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "data",
        "__thread int tls=7; int read_tls(void){return tls;} char data[32]={1};",
        true,
    );
    for (i, base) in [131072, 262144, 393216].into_iter().enumerate() {
        let base = format!("--global-base={base}");
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--no-gc-sections",
            "--export=fixed",
            "--export=read_tls",
            &base,
            "target.o",
            "fixed.o",
            "data.o",
        ];
        let log = link(dir, &args, false);
        if i > 0 {
            assert!(relocated(&log) > 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn pe_rvas_ignore_image_base_while_absolute_addresses_and_loader_records_change() {
    for triple in [
        "x86_64-pc-windows-msvc",
        "i686-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        let temp = fixture();
        let dir = temp.path();
        let narrow = triple.starts_with("i686");
        for i in 0u32..4 {
            let address = if narrow { ".long" } else { ".quad" };
            compile(
                dir,
                triple,
                "entry",
                &format!(
                    ".text\n.globl entry\nentry: ret\n.section .rdata,\"dr\"\n.rva entry\n.long {}\n{address} entry\n",
                    i + 7
                ),
                false,
            );
            let base = if narrow { 0x400000u64 } else { 0x140000000 };
            let base = format!("/base:{}", base + u64::from(i.saturating_sub(1)) * 0x100000);
            let args = [
                "--no-fork",
                "--stats",
                "/incremental",
                "/release",
                "/timestamp:0",
                "/entry:entry",
                "/subsystem:console",
                "/nodefaultlib",
                &base,
                "entry.o",
            ];
            let log = link(dir, &args, false);
            if i > 0 {
                assert!(relocated(&log) > 0, "{triple}: {log}");
            }
            fresh_equal(dir, &args);
        }
    }
}
#[test]
fn elf_calls_ignore_callee_sizes_but_still_follow_moved_bodies() {
    for (triple, call, ret) in [
        ("riscv64-linux-gnu", "call target", "ret"),
        ("powerpc64le-linux-gnu", "bl target", "blr"),
    ] {
        let temp = fixture();
        let dir = temp.path();
        compile(
            dir,
            triple,
            "entry",
            &format!(".text\n.globl entry\nentry: {call}\n{ret}\n"),
            false,
        );
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "-t",
            "-e",
            "entry",
            "entry.o",
            "target.o",
        ];
        for i in 0u32..4 {
            let padding = if i == 3 { 32 } else { 0 };
            compile(
                dir,
                triple,
                "target",
                &format!(
                    ".text\n.space {padding}\n.globl target\n.type target,@function\ntarget: {ret}\n.size target,{}\n",
                    4 + i * 4
                ),
                false,
            );
            let log = link(dir, &args, false);
            if i == 1 || i == 2 {
                assert!(relocated(&log) > 0, "{triple}: {log}");
            }
            if i == 3 {
                assert_eq!(relocated(&log), 0, "{triple}: {log}");
            }
            fresh_equal(dir, &args);
        }
    }
}
#[test]
fn elf_build_id_only_edits_retain_relocations() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: call target; ret\n",
        false,
    );
    compile(
        dir,
        "x86_64-linux-gnu",
        "target",
        ".text\n.globl target\ntarget: ret\n",
        false,
    );
    for (i, id) in ["01020304", "05060708", "090a0b0c"].into_iter().enumerate() {
        let id = format!("--build-id=0x{id}");
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "-t",
            "-e",
            "entry",
            &id,
            "entry.o",
            "target.o",
        ];
        let log = link(dir, &args, false);
        if i > 0 {
            assert!(relocated(&log) > 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn elf_relocations_still_observe_relaxation_and_size_options() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: mov target@GOTPCREL(%rip),%rax; ret\n.data\n.long target@SIZE\n",
        false,
    );
    for (i, relax) in ["--relax", "--no-relax", "--relax"].into_iter().enumerate() {
        compile(
            dir,
            "x86_64-linux-gnu",
            "target",
            &format!(
                ".text\n.globl target\n.type target,@function\ntarget: ret\n.size target,{}\n",
                i + 1
            ),
            false,
        );
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "-t",
            "-e",
            "entry",
            relax,
            "entry.o",
            "target.o",
        ];
        link(dir, &args, false);
        fresh_equal(dir, &args);
    }
}

#[test]
fn elf_dynamic_place_proofs_observe_apply_and_relr_modes() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".data\n.globl target\ntarget: .quad 7\n.globl pointer\npointer: .quad target\n",
        false,
    );
    for (apply, packing) in [
        ("--no-apply-dynamic-relocs", "--pack-dyn-relocs=none"),
        ("--no-apply-dynamic-relocs", "--pack-dyn-relocs=relr"),
        ("--apply-dynamic-relocs", "--pack-dyn-relocs=relr"),
        ("--apply-dynamic-relocs", "--pack-dyn-relocs=none"),
    ] {
        let args = [
            "--no-fork",
            "--stats",
            "--incremental",
            "-t",
            "-shared",
            "-Bsymbolic",
            apply,
            packing,
            "entry.o",
        ];
        link(dir, &args, false);
        fresh_equal(dir, &args);
    }
}
#[test]
fn wasm_archive_body_edits_with_dwarf_retain_selection() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int member(int); int fixed(int x){return member(x);}",
        true,
    );
    let args = [
        "--wasm",
        "--stats",
        "--incremental",
        "--no-entry",
        "--print-gc-sections",
        "--export=fixed",
        "entry.o",
        "lib.a",
    ];
    for (i, expression) in ["x+7", "x*x+8", "x*x*x+9"].into_iter().enumerate() {
        std::fs::write(
            dir.join("member.c"),
            format!("int member(int x){{return {expression};}}\n"),
        )
        .unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target", "wasm32", "-O1", "-g", "-c", "member.c", "-o", "member.o",
        ]));
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "member.o"]),
        );
        let log = link(dir, &args, false);
        if i > 0 {
            assert!(hits(&log, "archive-closure") > 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}

#[test]
fn wasm_archive_closures_keep_independent_native_call_variants() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int member(int); int fixed(int x){return member(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "helper",
        "int helper(int x){return x+17;}",
        true,
    );
    let args = [
        "--wasm",
        "--stats",
        "--incremental",
        "--no-entry",
        "--print-gc-sections",
        "--export=fixed",
        "entry.o",
        "lib.a",
    ];
    for i in 0..5 {
        let body = if i % 2 == 0 {
            "helper(x)"
        } else {
            "(int)(unsigned long)&helper+x"
        };
        compile(
            dir,
            "wasm32",
            "member",
            &format!("int helper(int); int member(int x){{return {body};}}"),
            true,
        );
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "member.o", "helper.o"]),
        );
        let log = link(dir, &args, false);
        if i >= 2 {
            assert!(hits(&log, "archive-closure") > 0, "{i}: {log}");
        }
        fresh_equal(dir, &args);
    }
}

#[test]
fn wasm_retained_closure_still_rejects_malformed_current_selected_bodies() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int member(int); int fixed(int x){return member(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "member",
        "int member(int x){return x+7;}",
        true,
    );
    let args = [
        "--wasm",
        "--stats",
        "--incremental",
        "--no-entry",
        "--print-gc-sections",
        "--export=fixed",
        "entry.o",
        "lib.a",
    ];
    checked(
        Command::new("llvm-ar")
            .current_dir(dir)
            .args(["rcs", "lib.a", "member.o"]),
    );
    link(dir, &args, false);
    let mut bytes = std::fs::read(dir.join("member.o")).unwrap();
    fn leb(bytes: &[u8], at: &mut usize) -> usize {
        let mut value = 0;
        let mut shift = 0;
        loop {
            let byte = bytes[*at];
            *at += 1;
            value |= usize::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return value;
            }
            shift += 7;
        }
    }
    let mut at = 8;
    loop {
        let id = bytes[at];
        at += 1;
        let size = leb(&bytes, &mut at);
        if id == 10 {
            assert_eq!(leb(&bytes, &mut at), 1);
            // Keep section framing and selection metadata intact, but claim a
            // body larger than the complete code section can contain.
            bytes[at] = 127;
            break;
        }
        at += size;
    }
    // Mutate the existing archive in place: llvm-ar itself rejects malformed
    // bodies while constructing an archive, before the linker can inspect it.
    let original = std::fs::read(dir.join("member.o")).unwrap();
    let mut archive = std::fs::read(dir.join("lib.a")).unwrap();
    let offset = archive
        .windows(original.len())
        .position(|w| w == original)
        .unwrap();
    archive[offset..offset + bytes.len()].copy_from_slice(&bytes);
    std::fs::write(dir.join("lib.a"), archive).unwrap();
    for cache in [dir.join("cache").into_os_string(), "0".into()] {
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", "out"])
            .env("BALD_CACHE", cache)
            .env("DEBUGINFOD_URLS", "")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "malformed selected body was accepted"
        );
    }
}
