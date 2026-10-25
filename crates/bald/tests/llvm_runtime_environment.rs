//! Runtime cache availability must not disable ordinary Mach-O LTO.
#![cfg(target_os = "macos")]
use bald_test_support_lto::audit::Toolchain;
use std::process::{Command, Output};

fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {output:?}");
    output
}

#[test]
fn macho_lto_without_helper_cache_keeps_fallback_and_strict_overrides() {
    let Some(toolchain) = Toolchain::discover() else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let linker = bin.join("bald");
    std::fs::copy(env!("CARGO_BIN_EXE_bald"), &linker).unwrap();
    let source = root.join("answer.c");
    std::fs::write(&source, "int main(void) { return 42; }\n").unwrap();
    let cache = root.join("cache-is-a-file");
    std::fs::write(&cache, "unavailable helper cache").unwrap();
    let sdk = success(Command::new("xcrun").arg("--show-sdk-path"));
    let sdk = String::from_utf8(sdk.stdout).unwrap();
    for mode in ["-fno-lto", "-flto=full", "-flto=thin"] {
        let object = root.join(format!("{mode}.o"));
        success(
            Command::new(&toolchain.clang)
                .args(["-c", "-O2", "-mmacosx-version-min=11.0", mode])
                .arg(&source)
                .arg("-o")
                .arg(&object),
        );
        let output = root.join(format!("{mode}.exe"));
        let command = || {
            let mut command = Command::new(&linker);
            command
                .env_remove("BALD_LTO_ADAPTER")
                .arg("--verbose")
                .env("BALD_CACHE", "0")
                .env("XDG_CACHE_HOME", &cache)
                .args([
                    "-arch",
                    std::env::consts::ARCH.replace("aarch64", "arm64").as_str(),
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                    "-syslibroot",
                    sdk.trim(),
                    "-lSystem",
                    "-lto_library",
                ])
                .arg(&toolchain.library)
                .arg(&object)
                .arg("-o")
                .arg(&output);
            command
        };
        let linked = success(&mut command());
        assert_eq!(Command::new(&output).status().unwrap().code(), Some(42));
        if mode == "-fno-lto" {
            continue;
        }
        let missing = root.join("missing-helper.dylib");
        let rejected = command()
            .arg("--lto-adapter")
            .arg(&missing)
            .output()
            .unwrap();
        assert!(!rejected.status.success(), "{rejected:?}");
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("missing-helper.dylib"));
        // Helper-only controls may not disappear into the C API fallback.
        let rejected = command().arg("--lto-CGO3").output().unwrap();
        if String::from_utf8_lossy(&linked.stderr).contains("using libLTO C API without a helper") {
            assert!(!rejected.status.success(), "{rejected:?}");
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("LTO helper cache"));
        } else {
            assert!(rejected.status.success(), "{rejected:?}");
        }
        // A supplied helper needs neither extraction nor runtime compilation.
        success(command().arg("--lto-adapter").arg(&toolchain.helper));
        assert_eq!(Command::new(&output).status().unwrap().code(), Some(42));
    }
}
