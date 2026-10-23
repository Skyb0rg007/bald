//! A normal MSVC Rust build uses MSYS2's prebuilt GNU-ABI LLVM SDK.
#![cfg(all(windows, feature = "lto"))]
use bald_dynamic_library::library::DynamicLibrary;
use std::{
    path::Path,
    process::{Command, Output},
};

fn success(command: &mut Command) -> Output {
    let result = command.output().unwrap();
    assert!(result.status.success(), "{command:?}: {result:?}");
    result
}

fn answer(path: &Path) -> anyhow::Result<i32> {
    let library = DynamicLibrary::open(path)?;
    type Answer = unsafe extern "C" fn() -> i32;
    let answer = bald_dynamic_library::symbol!(&library, "answer", Answer);
    // SAFETY: the fixture exports exactly this C function, and stays loaded.
    Ok(unsafe { answer() })
}

#[test]
fn msys2_sdk_embeds_a_helper_that_links_without_development_tools() {
    let Some(sdk) = std::env::var_os("BALD_TEST_MSYS2_SDK") else {
        assert!(std::env::var_os("BALD_REQUIRE_MSYS2_LTO").is_none());
        eprintln!("skipping: set BALD_TEST_MSYS2_SDK to a CLANG64 installation");
        return;
    };
    let sdk = Path::new(&sdk);
    let host = success(Command::new(sdk.join("bin/llvm-config.exe")).arg("--host-target"));
    assert!(String::from_utf8_lossy(&host.stdout).contains("windows-gnu"));
    let bald = std::env::var_os("BALD_TEST_INSTALLED_BALD")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_bald").into());
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let runtime = path("runtime-only/bin");
    std::fs::create_dir_all(&runtime).unwrap();
    for entry in std::fs::read_dir(sdk.join("bin")).unwrap() {
        let entry = entry.unwrap();
        if entry
            .path()
            .extension()
            .is_some_and(|ext| ext.to_string_lossy().eq_ignore_ascii_case("dll"))
        {
            let destination = runtime.join(entry.file_name());
            if std::fs::hard_link(entry.path(), &destination).is_err() {
                std::fs::copy(entry.path(), destination).unwrap();
            }
        }
    }
    assert!(runtime.join("libLTO.dll").is_file());
    let source = path("answer.c");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    for (target, flags) in [
        (
            "x86_64-pc-windows-msvc",
            &[
                "/machine:x64",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/export:answer",
            ][..],
        ),
        ("wasm32", &["--wasm", "--no-entry", "--export=answer"][..]),
    ] {
        for mode in ["-flto=full", "-flto=thin"] {
            let object = path("answer.o");
            success(
                Command::new(sdk.join("bin/clang.exe"))
                    .arg(format!("--target={target}"))
                    .args(["-O2", mode, "-c"])
                    .arg(&source)
                    .arg("-o")
                    .arg(&object),
            );
            for explicit in [false, true] {
                let output = path(if target == "wasm32" {
                    "answer.wasm"
                } else {
                    "answer.dll"
                });
                let mut command = Command::new(&bald);
                command
                    .env("PATH", "")
                    .env("BALD_CACHE", "0")
                    .env("LOCALAPPDATA", path("cache"))
                    .env_remove("BALD_LTO_ADAPTER")
                    .args(flags)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output);
                if target != "wasm32" {
                    command.arg("--no-fork");
                }
                if explicit {
                    command.arg("--lto-library").arg(runtime.join("libLTO.dll"));
                }
                let result = success(&mut command);
                assert!(
                    !String::from_utf8_lossy(&result.stderr).contains("building the LTO helper")
                );
                if target == "wasm32" {
                    assert!(std::fs::read(&output).unwrap().starts_with(b"\0asm"));
                } else {
                    assert_eq!(answer(&output).unwrap(), 42);
                }
            }
        }
    }
    // A source install extracted its embedded helper; no on-demand build.
    let cache = path("cache/bald/lto");
    assert!(std::fs::read_dir(&cache).unwrap().next().is_some());
    assert!(!cache.join("built").exists());
}
