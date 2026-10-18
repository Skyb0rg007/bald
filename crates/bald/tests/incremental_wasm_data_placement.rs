//! Data edits must revalidate pooling, zero-fill and generated metadata.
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
fn compile(dir: &Path, wide: bool, stem: &str, source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        if wide { "wasm64" } else { "wasm32" },
        "-O1",
        "-matomics",
        "-mbulk-memory",
        "-c",
        &format!("{stem}.c"),
        "-o",
        &format!("{stem}.o"),
    ]));
}
fn link(dir: &Path, shared: bool, fresh: bool, extra: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command
        .current_dir(dir)
        .args([
            "--wasm",
            "--stats",
            "--incremental",
            "--no-entry",
            "--export=a",
            "--export=b",
            "edit.o",
            "fixed.o",
            "-o",
            if fresh { "scratch/out" } else { "out" },
        ])
        .args(extra)
        .env(
            "BALD_CACHE",
            if fresh {
                "0".into()
            } else {
                dir.join("cache").into_os_string()
            },
        );
    if shared {
        command.args(["--shared-memory", "--max-memory=131072"]);
    }
    checked(&mut command)
}
fn strings(wide: bool, shared: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(dir, wide, "fixed", "const char *b(void){return \"ple\";}");
    for text in ["apple", "apric", "apple", "ample"] {
        compile(
            dir,
            wide,
            "edit",
            &format!("const char *a(void){{return \"{text}\";}}"),
        );
        link(dir, shared, false, &[]);
        if !wide && Command::new("node").arg("--version").output().is_ok() {
            // Verify the unchanged suffix consumer, independently of byte equality.
            let output = Command::new("node").args(["-e", "const fs=require('fs');const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[1])),{}).exports;process.stdout.write(Buffer.from(e.memory.buffer,e.b(),3).toString())"])
                .arg(dir.join("out")).output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"ple");
        }
        link(dir, shared, true, &[]);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
        assert!(link(dir, shared, false, &[]).contains("null-link"));
    }
    // A body edit with unchanged pooled bytes still uses the localized patch.
    compile(
        dir,
        wide,
        "edit",
        "const char *a(void){__asm__(\"nop\");return \"ample\";}",
    );
    assert!(link(dir, shared, false, &[]).contains("patch-link"));
    link(dir, shared, true, &[]);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}
#[test]
fn wasm32_shared_string_edits_preserve_unchanged_suffix_consumers() {
    strings(false, true);
}
#[test]
fn wasm64_shared_string_edits_preserve_unchanged_suffix_consumers() {
    strings(true, true);
}
#[test]
fn wasm32_active_string_edits_preserve_unchanged_suffix_consumers() {
    strings(false, false);
}
#[test]
fn module_name_cache_distinguishes_default_and_explicit_empty_names() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(dir, false, "edit", "int a(void){return 1;}");
    compile(dir, false, "fixed", "int b(void){return 2;}");
    for flags in [
        &[][..],
        &["--soname="][..],
        &["--soname=out"][..],
        &[],
        &["--soname="],
    ] {
        link(dir, false, false, flags);
        link(dir, false, true, flags);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}

fn bss(wide: bool, shared: bool, extra: &[&str], relocated: bool) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    compile(
        dir,
        wide,
        "fixed",
        "extern int value; int a(void){return value;} int b(void){return value;}",
    );
    for (step, value) in [7, 9, 0, 11, 0].into_iter().enumerate() {
        std::fs::write(dir.join("edit.s"), format!(
            ".section .data.target,\"\",@\n.type target,@object\ntarget: .int32 42\n.size target,4\n.section .bss.value,\"\",@\n.p2align 2\n.globl value\n.type value,@object\nvalue: {}.int32 {value}\n.size value,4\n",
            if relocated { ".int32 target\n" } else { "" }
        )).unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target",
            if wide { "wasm64" } else { "wasm32" },
            "-matomics",
            "-mbulk-memory",
            "-c",
            "edit.s",
            "-o",
            "edit.o",
        ]));
        let log = link(dir, shared, false, extra);
        if step == 1 || (step > 0 && (!extra.is_empty() || relocated)) {
            assert!(log.contains("patch-link"), "{log}");
        }
        link(dir, shared, true, extra);
        assert!(
            std::fs::read(dir.join("out")).unwrap()
                == std::fs::read(dir.join("scratch/out")).unwrap(),
            "wide={wide}, shared={shared}, value={value}, flags={extra:?}: {log}"
        );
        assert!(link(dir, shared, false, extra).contains("null-link"));
    }
}
#[test]
fn zero_fill_transitions_refresh_segments_and_initializers() {
    for wide in [false, true] {
        for shared in [false, true] {
            bss(wide, shared, &[], false);
            bss(wide, shared, &["--emit-relocs"], false);
        }
        bss(wide, false, &["-r"], false);
    }
}

#[test]
fn bss_zero_checks_observe_retained_relocation_values() {
    bss(false, true, &[], true);
    bss(false, false, &[], true);
}

#[test]
fn imported_bss_initializers_follow_raw_zero_transitions() {
    for wide in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        std::fs::create_dir(dir.join("scratch")).unwrap();
        compile(
            dir,
            wide,
            "fixed",
            "extern int value; int a(void){return value;} int b(void){return value;}",
        );
        for (step, value) in [7, 9, 0, 11, 0].into_iter().enumerate() {
            // The relocation's applied address is nonzero even when every raw
            // byte becomes zero. Imported-memory initializer planning reads raw bytes.
            std::fs::write(dir.join("edit.s"), format!(
                ".section .data.target,\"\",@\n.type target,@object\ntarget: .int32 42\n.size target,4\n.section .bss.value,\"\",@\n.p2align 2\n.globl value\n.type value,@object\nvalue: .int32 target\n.int32 {value}\n.size value,8\n"
            )).unwrap();
            checked(Command::new("clang").current_dir(dir).args([
                "-target",
                if wide { "wasm64" } else { "wasm32" },
                "-matomics",
                "-mbulk-memory",
                "-c",
                "edit.s",
                "-o",
                "edit.o",
            ]));
            let log = link(dir, false, false, &["--import-memory"]);
            link(dir, false, true, &["--import-memory"]);
            assert!(
                std::fs::read(dir.join("out")).unwrap()
                    == std::fs::read(dir.join("scratch/out")).unwrap(),
                "wide={wide}, value={value}: {log}"
            );
            if step == 1 {
                assert!(log.contains("patch-link:"), "{log}");
            }
            assert!(link(dir, false, false, &["--import-memory"]).contains("null-link"));
        }
    }
}
