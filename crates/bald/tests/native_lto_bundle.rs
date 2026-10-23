//! Offline release helpers serve installed runtimes without development files.
#![cfg(target_os = "linux")]
use bald_test_support_lto::{llvm_toolchain, newer::NewerLlvm};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};

fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    output
}

#[test]
fn newer_llvm_offline_helper_catalog_needs_no_sdk_on_the_users_machine() {
    let Some(newer) = NewerLlvm::find() else {
        return;
    };
    let (bin, library) = llvm_toolchain();
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    std::fs::create_dir_all(path("install/bin")).unwrap();
    let bald = path("install/bin/bald");
    std::fs::copy(env!("CARGO_BIN_EXE_bald"), &bald).unwrap();
    let catalog = path("install/lib/bald/lto-helpers");
    // Each SDK is needed by the release builder, never by the link process.
    let mut builds = Vec::new();
    for config in [bin.join("llvm-config"), newer.tool("llvm-config")] {
        builds.push(
            Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
                .args([
                    "run",
                    "--quiet",
                    "--locked",
                    "-p",
                    "bald-lto-build",
                    "--",
                    "--llvm-config",
                ])
                .arg(config)
                .arg("--bundle-dir")
                .arg(&catalog)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    for build in builds {
        let output = build.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let manifest = catalog.join("helpers.json");
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(value["helpers"].as_array().unwrap().len(), 2);
    assert_eq!(
        std::fs::metadata(&manifest).unwrap().permissions().mode() & 0o444,
        0o444
    );
    for entry in value["helpers"].as_array().unwrap() {
        assert_eq!(
            std::fs::metadata(catalog.join(entry["helper"].as_str().unwrap()))
                .unwrap()
                .permissions()
                .mode()
                & 0o444,
            0o444
        );
    }
    // An unwritable cache proves the release helper is used directly, without
    // extracting the Cargo helper or compiling a replacement in the cache.
    std::fs::write(path("blocked-cache"), "not a directory").unwrap();
    let source = path("answer.c");
    std::fs::write(&source, "int answer(void){return 42;}\n").unwrap();
    for (sdk, library) in [
        (bin, library),
        (newer.root.join("bin"), newer.root.join("lib/libLTO.so")),
    ] {
        let mirror = path(if sdk.starts_with(&newer.root) {
            "runtime-newer"
        } else {
            "runtime-build"
        });
        std::fs::create_dir_all(mirror.join("lib")).unwrap();
        std::fs::create_dir_all(mirror.join("bin")).unwrap();
        // Preserve the compiler resource-version marker used by installed-LLVM
        // discovery, without adding LLVM development headers to the mirror.
        let version = success(Command::new(sdk.join("clang")).arg("-dumpversion"));
        let version = String::from_utf8(version.stdout).unwrap();
        let major = version.trim().split('.').next().unwrap();
        std::fs::create_dir_all(mirror.join("lib/clang").join(major)).unwrap();
        let runtime = mirror.join("lib/libLTO.so");
        std::fs::copy(library, &runtime).unwrap();
        // A compiler wrapper establishes this toolchain's location. Its runtime
        // mirror deliberately has neither llvm-config nor any SDK headers.
        let clang = mirror.join("bin/clang");
        std::fs::write(
            &clang,
            format!(
                "#!/bin/sh\nexec '{}' \"$@\"\n",
                sdk.join("clang").to_string_lossy().replace('\'', "'\\''")
            ),
        )
        .unwrap();
        std::fs::set_permissions(&clang, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (target, flags) in [
            ("wasm32", &["--wasm", "--no-entry", "--export=answer"][..]),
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
                    "--lto-CGO2",
                ][..],
            ),
        ] {
            for mode in ["-flto=full", "-flto=thin"] {
                let object = path("answer.o");
                success(
                    Command::new(sdk.join("clang"))
                        .args(["-target", target, "-O2", mode, "-c"])
                        .arg(&source)
                        .arg("-o")
                        .arg(&object),
                );
                let output = path("out");
                let link = |explicit: bool| {
                    let mut command = Command::new(&bald);
                    command
                        .env_remove("BALD_LTO_ADAPTER")
                        .env("PATH", mirror.join("bin"))
                        .env("BALD_CACHE", "0")
                        .env("XDG_CACHE_HOME", path("blocked-cache"))
                        .args(flags)
                        .arg("--verbose")
                        .arg(&object)
                        .arg("-o")
                        .arg(&output);
                    if target != "wasm32" {
                        command.arg("--no-fork");
                    }
                    if explicit {
                        command
                            .arg(if target.contains("apple") {
                                "-lto_library"
                            } else {
                                "--lto-library"
                            })
                            .arg(&runtime);
                    }
                    command
                };
                for explicit in [false, true] {
                    let result = success(&mut link(explicit));
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    assert!(!stderr.contains("building the LTO helper"), "{stderr}");
                    assert!(output.is_file());
                    let bytes = std::fs::read(&output).unwrap();
                    let magic: &[u8] = if target == "wasm32" {
                        b"\0asm"
                    } else if target.contains("apple") {
                        &[0xcf, 0xfa, 0xed, 0xfe]
                    } else {
                        b"MZ"
                    };
                    assert!(bytes.starts_with(magic), "{target}: wrong output format");
                }
                // Explicit helper selections still win over a usable catalog.
                let bad = link(true)
                    .arg("--lto-adapter")
                    .arg(path("missing.so"))
                    .output()
                    .unwrap();
                assert!(!bad.status.success(), "{bad:?}");
            }
        }
    }
    let size: u64 = value["helpers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            std::fs::metadata(catalog.join(Path::new(entry["helper"].as_str().unwrap())))
                .unwrap()
                .len()
        })
        .sum();
    eprintln!("offline catalog: two helpers, {size} bytes; no LLVM libraries bundled");
}
