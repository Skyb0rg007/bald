//! The explicit source-install opt-out retains object linking and rejects LTO.
#![cfg(all(not(feature = "lto"), target_os = "linux"))]
use std::{path::Path, process::Command};

fn success(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
}

fn rejected(command: &mut Command, output: &Path) {
    std::fs::write(output, b"previous output").unwrap();
    let result = command.output().unwrap();
    assert!(!result.status.success(), "{command:?}: {result:?}");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("built without LTO support"), "{stderr}");
    assert!(stderr.contains("default `lto` feature"), "{stderr}");
    assert_eq!(std::fs::read(output).unwrap(), b"previous output");
}

#[test]
fn ordinary_objects_link_and_bitcode_is_rejected_for_every_format() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("answer.c");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    let clang = std::env::var_os("BALD_TEST_CLANG").unwrap_or_else(|| "clang".into());
    for (target, flags, magic) in [
        (
            "x86_64-unknown-linux-gnu",
            &["-shared"][..],
            &b"\x7fELF"[..],
        ),
        (
            "wasm32",
            &["--wasm", "--no-entry", "--export=answer"][..],
            &b"\0asm"[..],
        ),
        (
            "x86_64-pc-windows-msvc",
            &[
                "/machine:x64",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/export:answer",
            ][..],
            &b"MZ"[..],
        ),
        (
            "arm64-apple-macos11",
            &[
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ][..],
            &[0xcf, 0xfa, 0xed, 0xfe][..],
        ),
    ] {
        let input = root.path().join("answer.o");
        let output = root.path().join("out");
        let compile = |mode: &str| {
            let mut command = Command::new(&clang);
            command
                .args(["-target", target, "-O2", mode, "-c"])
                .arg(&source)
                .arg("-o")
                .arg(&input);
            command
        };
        let link = || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .env("BALD_CACHE", "0")
                .env("PATH", root.path().join("no-tools"))
                .env_remove("BALD_LTO_ADAPTER")
                .args(flags)
                .arg(&input)
                .arg("-o")
                .arg(&output);
            if target != "wasm32" {
                command.arg("--no-fork");
            }
            command
        };
        success(&mut compile("-fno-lto"));
        success(&mut link());
        assert!(std::fs::read(&output).unwrap().starts_with(magic));
        for mode in ["-flto=full", "-flto=thin"] {
            success(&mut compile(mode));
            // ELF raw bitcode needs an explicit ELF driver selection.
            let mut command = link();
            if target.contains("linux") {
                command.args(["-m", "elf_x86_64"]);
            }
            rejected(&mut command, &output);
            if !target.contains("linux") {
                let mut command = link();
                command
                    .arg(if target.contains("apple") {
                        "-lto_library"
                    } else {
                        "--lto-library"
                    })
                    .arg(root.path().join("missing-liblto"));
                rejected(&mut command, &output);
            }
        }
    }
}

#[test]
fn gcc_lto_and_explicit_plugins_are_rejected_before_loading() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("answer.c");
    let input = root.path().join("answer.o");
    let output = root.path().join("out.so");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    success(
        Command::new("gcc")
            .args(["-flto", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&input),
    );
    for explicit in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        command
            .args(["--no-fork", "-shared"])
            .arg(&input)
            .arg("-o")
            .arg(&output);
        if explicit {
            command
                .arg("-plugin")
                .arg(root.path().join("missing-plugin.so"));
        }
        rejected(&mut command, &output);
    }
}
