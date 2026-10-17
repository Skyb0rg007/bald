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
fn moved_site(arm: bool, kind: &str) {
    let temp = fixture();
    let dir = temp.path();
    let (triple, arch) = if arm {
        ("arm64-apple-macos11", "arm64")
    } else {
        ("x86_64-apple-macos11", "x86_64")
    };
    let section = if matches!(kind, "pageoff" | "branch" | "page") {
        ".section __TEXT,__site,regular,pure_instructions"
    } else {
        ".data"
    };
    let field = match kind {
        "difference" => ".quad _target - _base\n.long _target - _base",
        "pageoff" => "add x0, x0, _target@PAGEOFF",
        "page" => "adrp x0, _target@PAGE",
        "branch" if arm => "bl _target; ret",
        "branch" => "call _target; ret",
        "dylib" => ".quad _undefined_target",
        _ => ".quad _target",
    };
    let mut args = vec![
        "--no-fork",
        "--stats",
        "--incremental",
        "-static",
        "-arch",
        arch,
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
        "prefix.o",
        "edit.o",
    ];
    if kind == "dylib" {
        args.retain(|&arg| arg != "-static");
        args.extend([
            "-dylib",
            "-undefined",
            "dynamic_lookup",
            "-fixup_chains",
            "-install_name",
            "/test/libsite.dylib",
        ]);
    }
    for step in 0..4 {
        // Keep the page-offset fixture on layouts with the same target
        // low bits; a changed low offset must still invalidate the atom.
        let prefix_size = if kind == "pageoff" {
            [0, 4096, 8192, 16384][step]
        } else {
            step * 4096
        };
        compile(
            dir,
            triple,
            "prefix",
            &format!("{section}\n.space {}\n", prefix_size),
            false,
        );
        let target_section = if kind == "difference" {
            ".section __TEXT,__target,regular,pure_instructions"
        } else {
            ""
        };
        compile(
            dir,
            triple,
            "edit",
            &format!(
                ".text\n.globl _entry\n_entry: ret\n.globl _base\n_base: ret\n{target_section}\n.space {}\n.globl _target\n_target: ret\n{section}\n.globl _field\n_field: {field}\n",
                if step == 2 { 16 } else { 0 }
            ),
            false,
        );
        if kind == "dylib" && step == 2 {
            let source = std::fs::read_to_string(dir.join("edit.s")).unwrap();
            compile(
                dir,
                triple,
                "edit",
                &source.replace("_undefined_target", "_other_import"),
                false,
            );
        }
        let log = link(dir, &args, false);
        if matches!(kind, "branch" | "page") && step > 0 {
            assert_eq!(relocated(&log), 0, "step={step}: {log}");
        } else if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn x86_absolute_pointers_ignore_the_output_site() {
    moved_site(false, "absolute");
}
#[test]
fn arm64_absolute_pointers_ignore_the_output_site() {
    moved_site(true, "absolute");
}
#[test]
fn x86_symbol_differences_ignore_the_output_site() {
    moved_site(false, "difference");
}
#[test]
fn arm64_symbol_differences_ignore_the_output_site() {
    moved_site(true, "difference");
}
#[test]
fn arm64_page_offsets_ignore_the_output_site() {
    moved_site(true, "pageoff");
}

#[test]
fn x86_relative_fields_keep_the_output_site() {
    moved_site(false, "branch");
}
#[test]
fn arm64_branches_keep_the_output_site() {
    moved_site(true, "branch");
}
#[test]
fn arm64_page_relative_fields_keep_the_output_site() {
    moved_site(true, "page");
}
#[test]
fn x86_import_pointers_rebuild_chains_at_the_current_site() {
    moved_site(false, "dylib");
}
#[test]
fn arm64_import_pointers_rebuild_chains_at_the_current_site() {
    moved_site(true, "dylib");
}
