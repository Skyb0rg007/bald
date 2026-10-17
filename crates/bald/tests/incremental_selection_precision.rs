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
fn macho_selection_rebases_current_winners_after_geometry_and_file_edits() {
    let temp = fixture();
    let dir = temp.path();
    let base = [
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
    ];
    for step in 0..5 {
        compile(
            dir,
            "x86_64-apple-macos11",
            "edit",
            &format!(
                ".text\n.globl _entry\n_entry: call _target; ret\n.space {}\n.globl _target\n_target: mov $7,%eax; ret\n",
                [0, 16, 32, 48, 0][step]
            ),
            false,
        );
        let name = if step == 3 { "renamed.o" } else { "edit.o" };
        if step == 3 {
            std::fs::copy(dir.join("edit.o"), dir.join(name)).unwrap();
        }
        let args: Vec<_> = base.iter().copied().chain([name]).collect();
        let log = link(dir, &args, false);
        if step > 0 {
            assert!(hits(&log, "definitions") > 0, "step={step}: {log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn macho_selection_ignores_losing_weak_geometry_but_tracks_strength() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-apple-macos11",
        "entry",
        ".text\n.globl _entry\n_entry: call _chosen; ret\n",
        false,
    );
    compile(
        dir,
        "x86_64-apple-macos11",
        "first",
        ".text\n.globl _chosen\n.weak_definition _chosen\n_chosen: mov $7,%eax; ret\n",
        false,
    );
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
        "first.o",
        "second.o",
    ];
    for step in 0..4 {
        let weak = if step == 2 {
            ""
        } else {
            ".weak_definition _chosen\n"
        };
        compile(
            dir,
            "x86_64-apple-macos11",
            "second",
            &format!(
                ".text\n.space {}\n.globl _chosen\n{weak}_chosen: mov $9,%eax; ret\n",
                step * 16
            ),
            false,
        );
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert!(hits(&log, "definitions") > 0, "{step}: {log}");
        }
        if step == 2 {
            assert_eq!(hits(&log, "definitions"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
fn wasm_archive_geometry(selected: bool) {
    let temp = fixture();
    let dir = temp.path();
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
    for step in 0..4 {
        let size = [8, 64, 128, 8][step];
        let alignment = [4, 16, 64, 4][step];
        let entry = if selected {
            "int member(int); int fixed(int x){return member(x);}".into()
        } else {
            format!(
                "int member(int); volatile int geometry[{size}] __attribute__((aligned({alignment}))); int fixed(int x){{return member(x)+geometry[0];}}"
            )
        };
        let member = if selected {
            format!(
                "volatile int geometry[{size}] __attribute__((aligned({alignment}))); int member(int x){{return x+geometry[0];}}"
            )
        } else {
            "int member(int x){return x+7;}".into()
        };
        compile(dir, "wasm32", "entry", &entry, true);
        compile(dir, "wasm32", "member", &member, true);
        checked(
            Command::new("llvm-ar")
                .current_dir(dir)
                .args(["rcs", "lib.a", "member.o"]),
        );
        let log = link(dir, &args, false);
        if step > 0 {
            assert!(
                hits(&log, "archive-closure") > 0,
                "selected={selected} step={step}: {log}"
            );
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn wasm_archive_ignores_eager_data_geometry() {
    wasm_archive_geometry(false);
}
#[test]
fn wasm_archive_ignores_selected_data_geometry() {
    wasm_archive_geometry(true);
}
#[test]
fn wasm_definitions_ignore_local_metadata_and_unique_signature_edits() {
    let temp = fixture();
    let dir = temp.path();
    for step in 0..4 {
        let value = if step == 2 { "long long" } else { "int" };
        compile(
            dir,
            "wasm32",
            "edit",
            &format!(
                "volatile int geometry[{}]; __attribute__((noinline)) static {value} local_{step}({value} x){{return x+geometry[0];}} int fixed(int x){{return local_{step}(x);}}",
                8 + step * 16
            ),
            true,
        );
        let base = format!("--global-base={}", 131072 + step * 4096);
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            &base,
            "edit.o",
        ];
        let log = link(dir, &args, false);
        if step > 0 {
            assert!(hits(&log, "definitions") > 0, "{step}: {log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn wasm_direct_calls_ignore_data_merge_options_but_follow_function_indices() {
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
    compile(
        dir,
        "wasm32",
        "before",
        "int other(int x){return x+19;}",
        true,
    );
    for step in 0..3 {
        let merge = if step == 0 {
            "--merge-data-segments"
        } else {
            "--no-merge-data-segments"
        };
        let mut args = vec![
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            merge,
        ];
        if step == 2 {
            args.extend(["--export=other", "before.o"]);
        }
        args.extend(["entry.o", "member.o"]);
        let log = link(dir, &args, false);
        if step == 1 {
            assert!(relocated(&log) > 0, "{log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn pe_arm64_reuses_only_the_address_bits_consumed_by_each_field() {
    let temp = fixture();
    let dir = temp.path();
    let args = [
        "--no-fork",
        "--stats",
        "/incremental",
        "/release",
        "/timestamp:0",
        "/entry:entry",
        "/subsystem:console",
        "/nodefaultlib",
        "edit.o",
    ];
    for (step, pad) in [0, 4096, 4100].into_iter().enumerate() {
        compile(
            dir,
            "aarch64-pc-windows-msvc",
            "edit",
            &format!(
                ".text\n.globl entry\nentry: adrp x0,data\nadd x0,x0,:lo12:data\nldr w1,[x0,:lo12:data]\nret\n.data\n.space {pad}\n.globl data\ndata: .long 7\n"
            ),
            false,
        );
        let log = link(dir, &args, false);
        if step == 1 {
            assert_eq!(relocated(&log), 2, "{log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 1, "{log}");
        }
        fresh_equal(dir, &args);
    }
}

#[test]
fn wasm_duplicate_signatures_are_checked_against_current_types() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "wasm32",
        "entry",
        "int chosen(int); int fixed(int x){return chosen(x);}",
        true,
    );
    compile(
        dir,
        "wasm32",
        "first",
        "__attribute__((weak)) int chosen(int x){return x+7;}",
        true,
    );
    for step in 0..4 {
        let ty = if step == 2 { "long long" } else { "int" };
        compile(
            dir,
            "wasm32",
            "second",
            &format!(
                "static volatile int local_{step}; __attribute__((weak)) {ty} chosen({ty} x){{return x+9+local_{step};}}"
            ),
            true,
        );
        let base = format!("--global-base={}", 131072 + step * 4096);
        let args = [
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--print-gc-sections",
            "--export=fixed",
            &base,
            "entry.o",
            "first.o",
            "second.o",
        ];
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert!(hits(&log, "definitions") > 0, "step={step}: {log}");
        } else if step == 2 {
            assert_eq!(hits(&log, "definitions"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}

fn alias_name_to_chosen(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let word = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    };
    let mut at = 32;
    let mut table = None;
    for _ in 0..word(&bytes, 16) {
        if word(&bytes, at) == 2 {
            table = Some((
                word(&bytes, at + 8),
                word(&bytes, at + 12),
                word(&bytes, at + 16),
            ));
        }
        at += word(&bytes, at + 4);
    }
    let (symbols, count, strings) = table.unwrap();
    let mut chosen = None;
    let mut alias = None;
    for i in 0..count {
        let offset = symbols + i * 16;
        let name = word(&bytes, offset);
        let value = bytes[strings + name..].split(|&b| b == 0).next().unwrap();
        if value == b"_chosen" {
            chosen = Some(name as u32);
        }
        if value == b"_zzz_alias" {
            alias = Some(offset);
        }
    }
    let offset = alias.unwrap();
    bytes[offset..offset + 4].copy_from_slice(&chosen.unwrap().to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn macho_equal_valued_weak_and_strong_aliases_keep_the_selected_strength() {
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
        "edit.o",
    ];
    for step in 0..4 {
        let weak = if step == 2 {
            ".weak_definition _zzz_alias\n"
        } else {
            ""
        };
        compile(
            dir,
            "x86_64-apple-macos11",
            "edit",
            &format!(
                ".text\n.globl _entry\n_entry: call _chosen; ret\n.globl _chosen\n.weak_definition _chosen\n_chosen:\n.space {}\n.globl _zzz_alias\n{weak}_zzz_alias: mov $9,%eax; ret\n",
                step * 16
            ),
            false,
        );
        alias_name_to_chosen(&dir.join("edit.o"));
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert!(hits(&log, "definitions") > 0, "step={step}: {log}");
        } else if step == 2 {
            assert_eq!(hits(&log, "definitions"), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
