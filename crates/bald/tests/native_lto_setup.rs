//! A selected runtime can build its helper, then reuse it without an SDK.
#![cfg(target_os = "linux")]

use std::{os::unix::fs::PermissionsExt, process::Command};

#[test]
fn newer_llvm_explicit_liblto_builds_once_and_reuses_the_helper_without_development_files() {
    let Some(llvm) = bald_test_support_lto::newer::NewerLlvm::find() else {
        return;
    };
    for file in ["bin/llvm-config", "bin/clang++", "include/llvm/LTO/LTO.h"] {
        assert!(llvm.root.join(file).is_file(), "SDK missing {file}");
    }
    let t = tempfile::tempdir().unwrap();
    let path = |name: &str| t.path().join(name);
    for dir in ["sdk/bin", "sdk/lib"] {
        std::fs::create_dir_all(path(dir)).unwrap();
    }
    // Keep the selected library's canonical path in our mirror. Its sibling
    // llvm-config delegates to the real SDK until we remove that entry point.
    let library = path("sdk/lib/libLTO.so");
    std::fs::copy(llvm.root.join("lib/libLTO.so"), &library).unwrap();
    let config = path("sdk/bin/llvm-config");
    let real_config = llvm.tool("llvm-config");
    std::fs::write(
        &config,
        format!(
            "#!/bin/sh\nexec '{}' \"$@\"\n",
            real_config.to_string_lossy().replace('\'', "'\\''")
        ),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
    let inherited = std::env::var_os("LD_LIBRARY_PATH").unwrap_or_default();
    let libraries = std::env::join_paths(
        std::iter::once(llvm.root.join("lib")).chain(std::env::split_paths(&inherited)),
    )
    .unwrap();
    std::fs::write(path("main.c"), "int main(void){return 42;}\n").unwrap();
    let bald = bald_test_support_base::bald_executable();
    let mut built = false;
    for (target, flags) in [
        ("wasm32", &["--wasm", "--no-entry", "--export=main"][..]),
        (
            "x86_64-pc-windows-msvc",
            &[
                "/machine:x64",
                "/entry:main",
                "/nodefaultlib",
                "/subsystem:console",
            ][..],
        ),
        (
            "arm64-apple-macos11",
            &[
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
                "-static",
                "-e",
                "_main",
            ][..],
        ),
    ] {
        for mode in ["-flto=full", "-flto=thin"] {
            let object = path(&format!("{target}{mode}.o"));
            let compile = Command::new(llvm.tool("clang"))
                .args(["-target", target, "-O2", mode, "-c"])
                .arg(path("main.c"))
                .arg("-o")
                .arg(&object)
                .output()
                .unwrap();
            assert!(compile.status.success(), "{compile:?}");
            let output = path(&format!("out-{target}{mode}"));
            let link = |cache: &str, helper: Option<&std::path::Path>| {
                let mut command = Command::new(&bald);
                command
                    .env_remove("BALD_LTO_ADAPTER")
                    .env("BALD_CACHE", "0")
                    .env("XDG_CACHE_HOME", path(cache))
                    .env("LD_LIBRARY_PATH", &libraries)
                    .args(flags)
                    .arg("--verbose")
                    .arg(if target.contains("apple") {
                        "-lto_library"
                    } else {
                        "--lto-library"
                    })
                    .arg(&library)
                    .arg("-o")
                    .arg(&output)
                    .arg(&object);
                if target != "wasm32" {
                    command.arg("--no-fork");
                }
                if let Some(helper) = helper {
                    command.arg("--lto-adapter").arg(helper);
                }
                command.output().unwrap()
            };
            let result = link("cache", None);
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(result.status.success(), "{target} {mode}: {result:?}");
            assert_eq!(
                stderr.contains("building the LTO helper"),
                !built,
                "{stderr}"
            );
            if !built {
                std::fs::remove_file(&config).unwrap();
                built = true;
                let cached = link("cache", None);
                assert!(cached.status.success(), "{cached:?}");
                assert!(
                    !String::from_utf8_lossy(&cached.stderr).contains("building the LTO helper"),
                    "{cached:?}"
                );
            }
            // Explicit helper selections remain strict, even with a usable
            // cached helper: a typo must not silently select something else.
            let missing = path("missing-helper.so");
            let bad = link("cache", Some(&missing));
            assert!(!bad.status.success(), "{bad:?}");
            assert!(
                String::from_utf8_lossy(&bad.stderr).contains("missing-helper.so"),
                "{bad:?}"
            );
            if target == "arm64-apple-macos11" {
                // libLTO's C API can still serve Mach-O without a helper or
                // SDK, even when the helper cache cannot be created.
                std::fs::write(path("blocked-cache"), "not a directory").unwrap();
                let fallback = link("blocked-cache", None);
                assert!(fallback.status.success(), "{fallback:?}");
            } else {
                // With neither a helper nor the SDK, name the missing file
                // and the packages that supply it, rather than a vague mismatch.
                let absent = link("empty-cache", None);
                let why = String::from_utf8_lossy(&absent.stderr);
                assert!(!absent.status.success(), "{absent:?}");
                assert!(why.contains("sdk/bin/llvm-config is missing"), "{why}");
                assert!(why.contains(&format!("llvm-{}-dev", llvm.major)), "{why}");
            }
        }
    }
}
