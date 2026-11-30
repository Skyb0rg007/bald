use super::{SAMPLE, object_debug_info, sample, startup_object};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A small function compiled by clang for `target`, with `flags`; `None`
/// without a clang that targets it.
fn object(dir: &Path, name: &str, target: &str, flags: &[&str]) -> Option<PathBuf> {
    compiled(dir, name, "int value(int x) { return x + 1; }\n", target, flags)
}

fn compiled(dir: &Path, name: &str, text: &str, target: &str, flags: &[&str]) -> Option<PathBuf> {
    let source = dir.join(format!("{name}.c"));
    std::fs::write(&source, text).unwrap();
    let output = dir.join(format!("{name}.o"));
    let status = Command::new("clang")
        .args(["-c", "-O1", &format!("--target={target}")])
        .args(flags)
        .arg(&source)
        .arg("-o")
        .arg(&output)
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    status.success().then_some(output)
}

fn probe(path: &Path) -> Option<bool> {
    object_debug_info(&mut std::fs::File::open(path).unwrap())
}

#[test]
fn every_object_format_reports_its_debug_information() {
    let dir = tempfile::tempdir().unwrap();
    let mut checked = 0;
    for (target, debug) in [
        ("x86_64-linux-gnu", "-g"),
        ("i686-linux-gnu", "-g"),
        ("powerpc64-linux-gnu", "-g"),
        ("aarch64-linux-gnu", "-gz"),
        ("arm64-apple-macos11", "-g"),
        ("x86_64-w64-mingw32", "-g"),
        ("x86_64-pc-windows-msvc", "-gcodeview"),
        ("wasm32-unknown-unknown", "-g"),
        ("wasm64-unknown-unknown", "-g"),
    ] {
        let name = target.replace('-', "_");
        let (Some(with), Some(without)) = (
            object(dir.path(), &format!("{name}_g"), target, &["-g", debug]),
            object(dir.path(), &name, target, &["-g0"]),
        ) else {
            eprintln!("skipping {target}: no clang for it");
            continue;
        };
        assert_eq!(probe(&with), Some(true), "{target}");
        assert_eq!(probe(&without), Some(false), "{target}");
        checked += 1;
    }
    if checked == 0 {
        eprintln!("skipping: clang not found");
    }
}

#[test]
fn other_files_have_no_answer() {
    let dir = tempfile::tempdir().unwrap();
    for (name, bytes) in [("empty", &b""[..]), ("text", b"GROUP ( libc.so.6 )\n"), ("archive", b"!<arch>\n")] {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(probe(&path), None, "{name}");
    }
    // A truncated object's headers point past its end.
    if let Some(object) = object(dir.path(), "whole", "x86_64-linux-gnu", &["-g"]) {
        let bytes = std::fs::read(&object).unwrap();
        let cut = dir.path().join("cut.o");
        std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
        assert_eq!(probe(&cut), None);
    }
}

#[test]
fn startup_objects_are_recognised_by_name() {
    for name in ["crt1.o", "Scrt1.o", "rcrt1.o", "gcrt1.o", "crti.o", "crtn.o", "crtbeginS.o", "crtend.o"] {
        assert!(startup_object(Path::new(&format!("/usr/lib/{name}"))), "{name}");
    }
    for name in ["crt2.o", "dllcrt2.o", "clang_rt.crtbegin.o", "clang_rt.crtend-x86_64.o", "crtfastmath.o"] {
        assert!(startup_object(Path::new(name)), "{name}");
    }
    for name in ["main.o", "crt1.c", "crtc.o", "crt_parser.o", "concrete.o", "crt.c.o", "clang_rt.builtins.o"] {
        assert!(!startup_object(Path::new(name)), "{name}");
    }
}

#[test]
fn a_sample_answers_for_the_first_objects_only() {
    let dir = tempfile::tempdir().unwrap();
    let (Some(debug), Some(release)) = (
        object(dir.path(), "debug", "x86_64-linux-gnu", &["-g"]),
        object(dir.path(), "release", "x86_64-linux-gnu", &[]),
    ) else {
        eprintln!("skipping: clang not found");
        return;
    };
    let missing = dir.path().join("missing.o");
    let crt = dir.path().join("crt1.o");
    std::fs::copy(&debug, &crt).unwrap();
    // Startup objects and unreadable files are passed over.
    assert_eq!(sample([crt.as_path(), missing.as_path(), release.as_path()]), Some(false));
    assert_eq!(sample([crt.as_path(), release.as_path(), debug.as_path()]), Some(true));
    assert_eq!(sample([crt.as_path(), missing.as_path()]), None);
    assert_eq!(sample(std::iter::empty()), None);
    // An object with debug information after the sample is not read.
    let mut paths = vec![release.as_path(); SAMPLE];
    paths.push(debug.as_path());
    assert_eq!(sample(paths), Some(false));
}

/// Objects with too many sections to read whole: their last sections still
/// show their debug information.
#[test]
fn many_sections_are_read_from_the_end() {
    let dir = tempfile::tempdir().unwrap();
    // Enough functions, each in its own section, for an ELF name table and
    // a COFF section table over the whole-read limit.
    let text: String = (0..2500)
        .map(|n| format!("int a_function_with_a_long_enough_name_{n}(int x) {{ return x * {n}; }}\n"))
        .collect();
    for (target, debug) in
        [("x86_64-linux-gnu", "-g"), ("x86_64-w64-mingw32", "-g"), ("x86_64-pc-windows-msvc", "-gcodeview")]
    {
        let name = target.replace('-', "_");
        let flags = ["-ffunction-sections"];
        let (Some(with), Some(without)) = (
            compiled(dir.path(), &format!("{name}_g"), &text, target, &[&flags[..], &["-g", debug]].concat()),
            compiled(dir.path(), &name, &text, target, &["-ffunction-sections", "-g0"]),
        ) else {
            eprintln!("skipping {target}: no clang for it");
            continue;
        };
        assert!(std::fs::metadata(&without).unwrap().len() > 2 * super::WHOLE_NAMES, "{target}");
        assert_eq!(probe(&with), Some(true), "{target}");
        assert_eq!(probe(&without), Some(false), "{target}");
    }
}
